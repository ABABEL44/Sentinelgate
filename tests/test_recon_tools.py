"""Unit tests for the three new reconnaissance tools: Nikto, directory
discovery and the TLS/SSL checker — the sandbox scripts themselves, their
finding parsers, and policy/router wiring."""

import json
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from analysis import dir_findings, nikto_findings, tls_findings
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
    for tool in ("nikto", "dir_enum", "tls_check"):
        out = call(engine, queue, "analyst", tool, host="8.8.8.8", port=80)
        assert out["decision"] == "deny", tool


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
