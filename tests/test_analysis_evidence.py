from datetime import datetime
from pathlib import Path

from analysis.alert_triage import triage_alerts
from analysis.file_triage import entropy, triage_file
from analysis.log_analyzer import analyze_log

SAMPLES = Path(__file__).resolve().parent.parent / "sample_data" / "evidence"
NOW = datetime(2026, 12, 14, 8, 0, 0)


def _ssh(lines):
    return ("\n".join(lines) + "\n").encode()


def fail(sec, ip="203.0.113.5", user="root"):
    return f"Dec 13 10:00:{sec:02d} h sshd[1]: Failed password for {user} from {ip} port 22 ssh2"


def test_brute_force_needs_five_failures_in_two_minutes():
    ok = analyze_log(_ssh([fail(s) for s in (1, 5, 9, 13, 17)]), filename="a", year=2026, now=NOW)
    assert any("Brute-force" in f["title"] for f in ok["findings"])
    few = analyze_log(_ssh([fail(s) for s in (1, 5, 9, 13)]), filename="a", year=2026, now=NOW)
    assert not any("Brute-force" in f["title"] for f in few["findings"])


def test_slow_failures_are_not_a_burst():
    lines = [f"Dec 13 10:{m:02d}:00 h sshd[1]: Failed password for bob from 203.0.113.5 port 22 ssh2" for m in range(0, 10)]
    r = analyze_log(_ssh(lines), filename="a", year=2026, now=NOW)
    assert not any("Brute-force" in f["title"] for f in r["findings"])


def test_success_after_burst_is_critical():
    lines = [fail(s) for s in (1, 2, 3, 4, 5)]
    lines.append("Dec 13 10:01:00 h sshd[1]: Accepted password for root from 203.0.113.5 port 22 ssh2")
    r = analyze_log(_ssh(lines), filename="a", year=2026, now=NOW)
    assert r["findings"][0]["severity"] == "critical"
    assert r["findings"][0]["remediation"]["kind"] == "investigate_compromise"


def test_success_from_other_ip_is_not_compromise():
    lines = [fail(s) for s in (1, 2, 3, 4, 5)]
    lines.append("Dec 13 10:01:00 h sshd[1]: Accepted password for alice from 192.0.2.9 port 22 ssh2")
    r = analyze_log(_ssh(lines), filename="a", year=2026, now=NOW)
    assert not any(f["severity"] == "critical" for f in r["findings"])


def test_garbage_and_non_ip_do_not_crash():
    raw = b"\x00\xff garbage\nDec 13 10:00:01 h sshd[1]: Failed password for x from not_an_ip port 1 ssh2\n{bad json\n"
    r = analyze_log(raw, filename="g", year=2026, now=NOW)
    assert r["events_total"] == 1
    assert r["iocs"]["ips"] == []


def test_empty_file():
    r = analyze_log(b"", filename="e", now=NOW)
    assert r["events_total"] == 0 and r["findings"] == []


def test_sample_logs():
    ssh = analyze_log((SAMPLES / "auth.log").read_bytes(), filename="auth.log", year=2026, now=NOW)
    assert ssh["findings"][0]["severity"] == "critical"
    assert "203.0.113.77" in ssh["iocs"]["ips"]
    assert len(ssh["file"]["sha256"]) == 64
    kc = analyze_log((SAMPLES / "keycloak.log").read_bytes(), filename="keycloak.log", now=NOW)
    assert kc["format"] == "keycloak-json"
    assert any(f["severity"] == "critical" for f in kc["findings"])


def test_year_rollover_uses_previous_year():
    line = b"Dec 31 23:59:59 h sshd[1]: Failed password for x from 203.0.113.5 port 1 ssh2\n"
    r = analyze_log(line, filename="y", now=datetime(2027, 1, 2))
    assert r["period"]["start"].startswith("2026-12-31")


def test_triage_flags_demo_script_and_defangs():
    r = triage_file((SAMPLES / "suspicious_demo.sh").read_bytes(), filename="s.sh")
    assert r["verdict"].startswith("suspicious")
    assert r["iocs"]["ips"] == ["203[.]0[.]113[.]50"]
    assert all("http://" not in u for u in r["iocs"]["urls"])


def test_triage_clean_file_wording_is_modest():
    r = triage_file(b"hello world\n", filename="n.txt")
    assert "does not prove" in r["verdict"]


def test_eicar_marker_is_info_only():
    marker = "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE"
    r = triage_file(marker.encode(), filename="t.com")
    assert [f["severity"] for f in r["findings"]] == ["info"]


def test_double_extension_and_entropy():
    r = triage_file(b"MZ" + bytes(range(256)) * 20, filename="invoice.pdf.exe")
    titles = [f["title"] for f in r["findings"]]
    assert "Double file extension" in titles and "High entropy (possibly packed or encrypted)" in titles
    assert entropy(b"") == 0.0


def test_triage_never_executes(tmp_path):
    marker = tmp_path / "ran"
    script = f"#!/bin/sh\ntouch {marker}\n".encode()
    triage_file(script, filename="x.sh")
    assert not marker.exists()


def test_alert_ranking_and_bad_input():
    r = triage_alerts((SAMPLES / "alerts.json").read_bytes(), filename="alerts.json")
    assert r["groups"][0]["rule_id"] == "100103"
    assert r["alerts_total"] == 12
    bad = triage_alerts(b'{"rule": 5}\nnot json\n[1,2]\n{"rule":{"level":"x"}}\n', filename="b")
    assert bad["alerts_total"] == 2
    assert triage_alerts(b"[not json", filename="c")["alerts_total"] == 0


def test_deeply_nested_json_does_not_crash():
    assert triage_alerts(b"[" * 50000, filename="a")["alerts_total"] == 0
    assert triage_alerts((b"[" * 50000 + b"\n") * 2, filename="a")["alerts_total"] == 0
    r = analyze_log(b"{" * 50000 + b"\n", filename="k.log", now=NOW)
    assert r["events_total"] == 0
