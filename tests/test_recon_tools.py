"""Unit tests for the three new reconnaissance tools: Nikto, directory
discovery and the TLS/SSL checker — the sandbox scripts themselves, their
finding parsers, and policy/router wiring."""

import json
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from analysis import dir_findings, gobuster_findings, nikto_findings, tls_findings
from tests.test_workflows import call, env  # noqa: F401
from tool_router import router

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Nikto output parsing (no real nikto binary needed to test the parser)
# ---------------------------------------------------------------------------

def test_nikto_parses_findings_and_skips_banner_lines():
    raw = (
        "- Nikto v2.1.5\n"
        "+ Target IP: 10.50.0.12\n"
        "+ Server: Werkzeug 2.0.1\n"
        "+ /admin/: Admin login page/section found.\n"
        "+ OSVDB-3233: /icons/README: Apache default file found.\n"
        "+ /.git/HEAD: Git repository found, this should not be exposed.\n"
        "+ 1 host(s) tested\n"
    )
    result = nikto_findings.parse_and_assess(raw, target="10.50.0.12:8080")
    titles = {f["title"] for f in result["findings"]}
    assert "Admin login page/section found." in titles
    assert "Apache default file found." in titles
    assert not any("Target IP" in t or "Server:" in t or "host(s) tested" in t for t in titles)
    git_finding = next(f for f in result["findings"] if "Git repository" in f["title"])
    assert git_finding["severity"] == "medium" and git_finding["target"] == "10.50.0.12:8080/.git/HEAD"


def test_nikto_empty_and_garbage_input_does_not_crash():
    assert nikto_findings.parse_and_assess("", target="t")["findings"] == []
    assert nikto_findings.parse_and_assess("\x00garbage\nnot a nikto line\n", target="t")["findings"] == []


# ---------------------------------------------------------------------------
# Directory discovery: real sandbox script against a local HTTP server
# ---------------------------------------------------------------------------

class DirHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/.git/HEAD":
            self.send_response(200)
        elif self.path == "/admin":
            self.send_response(403)
        else:
            self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def test_dir_enum_script_runs_fixed_wordlist_against_real_server():
    httpd = HTTPServer(("127.0.0.1", 0), DirHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        out = subprocess.run([sys.executable, str(ROOT / "sandbox" / "dir_enum.py"), "--target", "127.0.0.1",
                              "--port", str(httpd.server_address[1])], capture_output=True, text=True, timeout=30)
    finally:
        httpd.shutdown()
    assert out.returncode == 0, out.stderr
    data = json.loads(out.stdout)
    assert len(data["results"]) == len(set(r["path"] for r in data["results"]))  # no duplicate paths
    by_path = {r["path"]: r for r in data["results"]}
    assert by_path["/.git/HEAD"]["status"] == 200
    assert by_path["/admin"]["status"] == 403
    assert len(data["results"]) > 100  # curated wordlist is well beyond the original ~30 paths


def test_dir_enum_wordlist_has_no_duplicates_and_covers_key_categories():
    sys.path.insert(0, str(ROOT / "sandbox"))
    import dir_enum
    assert len(dir_enum.PATHS) == len(set(dir_enum.PATHS))
    assert len(dir_enum.PATHS) > 100
    for must_have in ("/.env", "/.git/HEAD", "/wp-config.php", "/actuator/health",
                      "/.aws/credentials", "/phpmyadmin/"):
        assert must_have in dir_enum.PATHS


def test_dir_enum_run_always_returns_one_result_per_path_in_order():
    sys.path.insert(0, str(ROOT / "sandbox"))
    import dir_enum
    paths = ["/a", "/b", "/c"]
    results = dir_enum.run("127.0.0.1", 1, paths)  # nothing listening -> every call errors fast
    assert [r["path"] for r in results] == paths
    assert all("error" in r for r in results)


def test_dir_enum_run_stops_waiting_once_the_deadline_passes():
    sys.path.insert(0, str(ROOT / "sandbox"))
    import dir_enum

    def slow_check(host, port, path):
        time.sleep(0.2)
        return {"path": path, "status": 200, "content_type": "", "length": "0"}

    old_deadline, old_check = dir_enum.DEADLINE, dir_enum.check
    dir_enum.DEADLINE = 0.001  # effectively zero: every result should be reported as skipped
    dir_enum.check = slow_check
    try:
        results = dir_enum.run("ignored", 1, ["/a", "/b", "/c"])
    finally:
        dir_enum.DEADLINE, dir_enum.check = old_deadline, old_check
    assert len(results) == 3
    assert all("error" in r for r in results)  # skipped/time-budget-exceeded, not a real response


def test_dir_enum_script_rejects_bad_target():
    out = subprocess.run([sys.executable, str(ROOT / "sandbox" / "dir_enum.py"), "--target", "a;touch x",
                          "--port", "80"], capture_output=True, text=True)
    assert out.returncode != 0


def test_dir_findings_severity_by_path_and_ignores_404():
    data = {"target": "t", "port": 1, "results": [
        {"path": "/.git/HEAD", "status": 200, "content_type": "text/plain"},
        {"path": "/backup.sql", "status": 200, "content_type": "application/sql"},
        {"path": "/wp-admin/", "status": 200, "content_type": "text/html"},
        {"path": "/console", "status": 401, "content_type": ""},
        {"path": "/nothere", "status": 404, "content_type": ""},
        {"path": "/", "status": 200, "content_type": "text/html"},
        {"path": "/x", "error": "ConnectionRefusedError: boom"},
    ]}
    findings = dir_findings.findings_from_dir_enum(data)
    by_target = {f["target"]: f for f in findings}
    assert by_target["t:1/.git/HEAD"]["severity"] == "high"
    assert by_target["t:1/backup.sql"]["severity"] == "medium"
    assert by_target["t:1/wp-admin/"]["severity"] == "medium"
    assert by_target["t:1/console"]["severity"] == "low"
    assert len(findings) == 4  # /nothere, / and the error entry are excluded


def test_json_loads_or_none_is_defensive():
    assert dir_findings.json_loads_or_none("not json") is None
    assert dir_findings.json_loads_or_none("[1,2,3]") is None  # not an object
    assert dir_findings.json_loads_or_none("[" * 50000) is None  # deep nesting doesn't crash


# ---------------------------------------------------------------------------
# gobuster: output parsing + shared severity classification with dir_enum
# ---------------------------------------------------------------------------

def test_gobuster_parses_result_lines_redirects_and_skips_banner():
    raw = (
        "===============================================================\n"
        "Gobuster v3.5\n"
        "===============================================================\n"
        "/admin                (Status: 200) [Size: 1234]\n"
        "/images               (Status: 301) [Size: 169] [--> /images/]\n"
        "/.git/HEAD            (Status: 200) [Size: 23]\n"
        "Progress: 112 / 112 (100.00%)\n"
        "===============================================================\n"
        "Finished\n"
        "===============================================================\n"
    )
    results = gobuster_findings.parse(raw)
    by_path = {r["path"]: r for r in results}
    assert len(results) == 3
    assert by_path["/admin"] == {"path": "/admin", "status": 200, "size": 1234, "redirect": None}
    assert by_path["/images"]["redirect"] == "/images/"
    assert by_path["/.git/HEAD"]["status"] == 200


def test_gobuster_findings_share_severity_rules_with_dir_enum():
    raw = (
        "/.git/HEAD            (Status: 200) [Size: 23]\n"
        "/backup.sql           (Status: 200) [Size: 99]\n"
        "/console              (Status: 401) [Size: 0]\n"
        "/nothere              (Status: 404) [Size: 0]\n"
    )
    result = gobuster_findings.findings_from_gobuster(raw, target="10.50.0.12:8080")
    by_target = {f["target"]: f for f in result["findings"]}
    assert by_target["10.50.0.12:8080/.git/HEAD"]["severity"] == "high"
    assert by_target["10.50.0.12:8080/backup.sql"]["severity"] == "medium"
    assert by_target["10.50.0.12:8080/console"]["severity"] == "low"
    assert len(result["findings"]) == 3  # the 404 is excluded, same as dir_enum


def test_gobuster_empty_and_garbage_input_does_not_crash():
    assert gobuster_findings.parse("") == []
    assert gobuster_findings.parse("not a gobuster line\n\x00garbage\n") == []
    assert gobuster_findings.findings_from_gobuster("garbage only", target="t")["findings"] == []


# ---------------------------------------------------------------------------
# TLS/SSL check: real sandbox script against a local TLS server
# ---------------------------------------------------------------------------

def _self_signed_cert(tmp_path):
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("127.0.0.1")]), critical=False)
            .sign(key, hashes.SHA256()))
    key_path, cert_path = tmp_path / "k.pem", tmp_path / "c.pem"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                            serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(cert_path), str(key_path)


def test_tls_check_script_against_real_self_signed_server(tmp_path):
    cert_path, key_path = _self_signed_cert(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    httpd = HTTPServer(("127.0.0.1", 0), DirHandler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        out = subprocess.run([sys.executable, str(ROOT / "sandbox" / "tls_check.py"), "--target", "127.0.0.1",
                              "--port", str(httpd.server_address[1])], capture_output=True, text=True, timeout=30)
    finally:
        httpd.shutdown()
    assert out.returncode == 0, out.stderr
    data = json.loads(out.stdout)
    assert "error" not in data
    assert data["handshake"]["protocol"].startswith("TLSv1")
    findings = tls_findings.findings_from_tls(data)
    assert any("self-signed" in f["title"] for f in findings)


def test_tls_check_script_handles_connection_failure():
    out = subprocess.run([sys.executable, str(ROOT / "sandbox" / "tls_check.py"), "--target", "127.0.0.1",
                          "--port", "1"], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0
    data = json.loads(out.stdout)
    findings = tls_findings.findings_from_tls(data)
    assert "error" in data and findings[0]["severity"] == "info"


def test_tls_check_script_rejects_bad_target():
    out = subprocess.run([sys.executable, str(ROOT / "sandbox" / "tls_check.py"), "--target", "a;id",
                          "--port", "443"], capture_output=True, text=True)
    assert out.returncode != 0


def test_tls_findings_expired_and_legacy_protocol():
    data = {"target": "t", "port": 443,
            "handshake": {"protocol": "TLSv1.2", "subject": {"commonName": "t"}, "issuer": {"commonName": "ca"},
                          "not_after": "2000-01-01T00:00:00+00:00", "subject_alt_names": ["t"]},
            "legacy_accepted": ["SSLv3", "TLSv1"]}
    findings = tls_findings.findings_from_tls(data)
    by_title = {f["title"]: f for f in findings}
    assert any("has expired" in t for t in by_title) and \
        next(f for t, f in by_title.items() if "has expired" in t)["severity"] == "critical"
    assert next(f for t, f in by_title.items() if "SSLv3" in t)["severity"] == "high"
    assert next(f for t, f in by_title.items() if "TLSv1" in t and "SSLv3" not in t)["severity"] == "medium"


# ---------------------------------------------------------------------------
# Policy + router wiring: enabled, scoped, saved, feed into the report
# ---------------------------------------------------------------------------

def test_new_tools_are_enabled_and_scope_checked(env):  # noqa: F811
    engine, queue, store, scan, tmp = env
    for tool in ("nikto", "dir_enum", "tls_check", "gobuster"):
        out = call(engine, queue, "analyst", tool, host="8.8.8.8", port=80)
        assert out["decision"] == "deny", tool


def test_gobuster_result_saves_and_feeds_remediation(env, monkeypatch):  # noqa: F811
    engine, queue, store, scan, tmp = env
    monkeypatch.setitem(router.ADAPTERS, "gobuster",
                        lambda request: "/admin                (Status: 200) [Size: 1234]\n")
    out = call(engine, queue, "analyst", "gobuster", host="10.50.0.12", port=8080)
    assert out["decision"] == "allow" and out["artifact_id"] and "finding(s)" in out["output"]
    plan = call(engine, queue, "analyst", "remediation_plan", params={"artifact_ids": [out["artifact_id"]]})
    assert plan["artifact_id"]
    report = call(engine, queue, "analyst", "report",
                 params={"artifact_ids": [out["artifact_id"], plan["artifact_id"]]})
    assert report["decision"] == "allow"
    markdown = store.get(report["artifact_id"])["data"]["markdown"]
    assert "/admin" in markdown


def test_nikto_and_dir_enum_results_save_and_feed_remediation(env, monkeypatch):  # noqa: F811
    engine, queue, store, scan, tmp = env
    monkeypatch.setitem(router.ADAPTERS, "nikto",
                        lambda request: "+ /.git/HEAD: Git repository found, this should not be exposed.\n")
    monkeypatch.setitem(router.ADAPTERS, "dir_enum",
                        lambda request: json.dumps({"target": "10.50.0.12", "port": 8080,
                                                    "results": [{"path": "/admin", "status": 200, "content_type": "text/html"}]}))
    nikto_out = call(engine, queue, "analyst", "nikto", host="10.50.0.12", port=8080)
    dir_out = call(engine, queue, "analyst", "dir_enum", host="10.50.0.12", port=8080)
    assert nikto_out["artifact_id"] and dir_out["artifact_id"]
    plan = call(engine, queue, "analyst", "remediation_plan",
               params={"artifact_ids": [nikto_out["artifact_id"], dir_out["artifact_id"]]})
    assert plan["artifact_id"]
    report = call(engine, queue, "analyst", "report",
                 params={"artifact_ids": [nikto_out["artifact_id"], dir_out["artifact_id"], plan["artifact_id"]]})
    assert report["decision"] == "allow"
    markdown = store.get(report["artifact_id"])["data"]["markdown"]
    assert "Git repository" in markdown and "/admin" in markdown


def test_tls_check_result_saves_and_scope_rechecked(env, monkeypatch):  # noqa: F811
    engine, queue, store, scan, tmp = env
    page = json.dumps({"target": "10.50.0.12", "port": 443,
                       "handshake": {"protocol": "TLSv1.3", "subject": {"commonName": "10.50.0.12"},
                                    "issuer": {"commonName": "10.50.0.12"},
                                    "not_after": "2099-01-01T00:00:00+00:00", "subject_alt_names": ["10.50.0.12"]},
                       "legacy_accepted": []})
    monkeypatch.setitem(router.ADAPTERS, "tls_check", lambda request: page)
    out = call(engine, queue, "analyst", "tls_check", host="10.50.0.12", port=443)
    assert out["artifact_id"] and "finding(s)" in out["output"]
    data = json.loads(store._path(out["artifact_id"]).read_text())
    data["target"] = {"host": "8.8.8.8", "port": 443}
    store._path(out["artifact_id"]).write_text(json.dumps(data))
    rechecked = call(engine, queue, "analyst", "remediation_plan", params={"artifact_ids": [out["artifact_id"]]})
    assert rechecked["decision"] == "deny" and "no longer in scope" in rechecked["reason"]


# ---------------------------------------------------------------------------
# Packet capture analysis (digital forensics)
# ---------------------------------------------------------------------------

import socket as _socket
import struct as _struct

from analysis import pcap_analyzer


def _pcap_bytes(packets: list[bytes]) -> bytes:
    out = _struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for data in packets:
        out += _struct.pack("<IIII", 0, 0, len(data), len(data)) + data
    return out


def _eth(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return b"\x00" * 6 + b"\x00" * 6 + _struct.pack(">H", ethertype) + payload


def _ipv4(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64) -> bytes:
    ver_ihl = (4 << 4) | 5
    hdr = _struct.pack(">BBHHHBBH4s4s", ver_ihl, 0, 20 + len(payload), 0, 0, ttl, proto, 0,
                       _socket.inet_aton(src), _socket.inet_aton(dst))
    return hdr + payload


def _tcp(sport: int, dport: int, flags: int, payload: bytes) -> bytes:
    return _struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 0, 0, 0) + payload


def _udp(sport: int, dport: int, payload: bytes) -> bytes:
    return _struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def test_pcap_analyzer_finds_plaintext_creds_dns_and_port_scan():
    SYN, PSH_ACK = 0x02, 0x18
    http_req = b"GET /login?user=demo&pass=demo123 HTTP/1.1\r\nHost: x\r\n\r\n"
    dns_q = (_struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00"
             + _struct.pack(">HH", 1, 1))
    packets = [_eth(_ipv4("192.0.2.10", "198.51.100.20", 6, _tcp(51000, 80, PSH_ACK, http_req))),
               _eth(_ipv4("192.0.2.10", "8.8.8.8", 17, _udp(40000, 53, dns_q)))]
    packets += [_eth(_ipv4("203.0.113.50", "198.51.100.20", 6, _tcp(45000, p, SYN, b"")))
                for p in range(1000, 1020)]
    raw = _pcap_bytes(packets)
    data = pcap_analyzer.analyze_pcap(raw, filename="t.pcap")
    assert data["packet_count"] == 22 and not data["truncated"]
    assert data["dns_queries"] == ["example.com"]
    assert data["plaintext_credentials"][0]["service"] == "HTTP"
    assert data["port_scan_suspects"] == [{"src": "203.0.113.50", "distinct_ports": 20}]
    assert data["syn_scan_suspects"][0]["syn_count"] == 20
    findings = pcap_analyzer.findings_from_pcap(data)
    sev = {f["severity"] for f in findings}
    assert "high" in sev and "medium" in sev
    assert all(f["severity"] != "info" for f in findings)  # real hits, no "nothing found" filler


def test_pcap_analyzer_clean_capture_reports_info_only():
    packets = [_eth(_ipv4("192.0.2.10", "198.51.100.20", 6, _tcp(51000, 443, 0x10, b"\x16\x03\x03")))]
    data = pcap_analyzer.analyze_pcap(_pcap_bytes(packets), filename="clean.pcap")
    findings = pcap_analyzer.findings_from_pcap(data)
    assert len(findings) == 1 and findings[0]["severity"] == "info"


def test_pcap_analyzer_rejects_bad_magic_and_short_files():
    with pytest.raises(pcap_analyzer.PcapError):
        pcap_analyzer.analyze_pcap(b"not a pcap file at all", filename="x")
    with pytest.raises(pcap_analyzer.PcapError):
        pcap_analyzer.analyze_pcap(b"\x00\x00", filename="x")


def test_pcap_analyzer_handles_truncated_capture_gracefully():
    # A capture file cut off mid-packet should stop cleanly, not raise.
    raw = _pcap_bytes([_eth(_ipv4("192.0.2.1", "192.0.2.2", 1, b"\x00" * 8))])[:-5]
    data = pcap_analyzer.analyze_pcap(raw, filename="cut.pcap")
    assert data["packet_count"] == 0  # the one packet was truncated, so it's skipped


def test_pcap_analyze_tool_enabled_reads_sample_and_feeds_report(env):  # noqa: F811
    engine, queue, store, scan, tmp = env
    out = call(engine, queue, "analyst", "pcap_analyze", params={"path": "samples/sample_capture.pcap"})
    assert out["decision"] == "allow" and out["artifact_id"]
    assert "Plaintext HTTP" in out["output"]
    plan = call(engine, queue, "analyst", "remediation_plan", params={"artifact_ids": [out["artifact_id"]]})
    assert plan["artifact_id"]
    report = call(engine, queue, "analyst", "report",
                 params={"artifact_ids": [out["artifact_id"], plan["artifact_id"]]})
    assert report["decision"] == "allow"
    markdown = store.get(report["artifact_id"])["data"]["markdown"]
    assert "Plaintext HTTP" in markdown


def test_pcap_analyze_rejects_path_outside_evidence(env):  # noqa: F811
    engine, queue, store, scan, tmp = env
    out = call(engine, queue, "analyst", "pcap_analyze", params={"path": "../../etc/passwd"})
    assert out["decision"] == "deny"
