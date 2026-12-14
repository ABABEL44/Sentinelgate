import json
from http.client import HTTPConnection


def req(method, path, payload=None, headers=None, raw=False):
    conn = HTTPConnection("127.0.0.1", 8081, timeout=5)
    hdrs = dict(headers or {})
    body = None
    if payload is not None:
        body = json.dumps(payload)
        hdrs["Content-Type"] = "application/json"
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read()
    out = (resp.status, data if raw else json.loads(data), dict(resp.getheaders()))
    conn.close()
    return out


def chat(message, role="analyst"):
    return req("POST", "/chat", {"user": "u", "role": role, "message": message})[1]


def test_chat_analyzes_sample_log_end_to_end():
    d = chat("analyze samples/auth.log")
    assert d["decision"] == "allow" and d["artifact_id"]
    assert "critical" in d["output"]
    status, record, _ = req("GET", f"/artifacts/{d['artifact_id']}")
    assert status == 200 and record["tool"] == "log_analyze" and record["data"]["findings"]


def test_chat_triage_file_and_alerts():
    f = chat("triage file samples/suspicious_demo.sh")
    assert "suspicious" in f["output"]
    a = chat("triage alerts samples/alerts.json")
    assert "100103" in json.dumps(a) or a["artifact_id"]


def test_chat_traversal_is_denied():
    d = chat("analyze ../policy/policy.yaml")
    assert d.get("decision") == "deny" or "artifact_id" not in d
    d2 = chat("triage file /etc/passwd")
    assert d2.get("decision") == "deny" or "artifact_id" not in d2


def test_chat_help_and_missing_file():
    assert "assess" in chat("help")["message"]
    assert "Which file" in chat("analyze the log")["message"]


def test_assess_out_of_scope_is_denied_without_scanning():
    status, d, _ = req("POST", "/assess", {"user": "u", "role": "analyst", "target_host": "8.8.8.8", "target_port": 80})
    assert status == 200 and d["ok"] is False and d["steps"][0]["decision"] == "deny"


def test_assess_validates_input():
    assert req("POST", "/assess", {"user": "u", "role": "analyst", "target_host": 5, "target_port": "x"})[0] == 400


def test_evidence_listing_has_samples_only_names():
    status, d, _ = req("GET", "/evidence")
    paths = [f["path"] for f in d["files"]]
    assert "samples/auth.log" in paths and all(".." not in p for p in paths)


def test_artifact_id_validation_and_unknown():
    assert req("GET", "/artifacts/../../etc/passwd")[0] == 404
    assert req("GET", "/artifacts/" + "0" * 32)[0] == 404
    assert req("GET", "/reports/" + "0" * 32 + ".html")[0] == 404


def test_report_served_with_csp_and_nosniff():
    d = chat("analyze samples/keycloak.log")
    # Build a report through the tool-request API.
    status, r, _ = req("POST", "/tool-request", {
        "user": "u", "role": "analyst", "tool": "report", "target_host": "", "target_port": None,
        "params": {"artifact_ids": [d["artifact_id"]], "title": "<script>alert(1)</script>"}})
    assert r["artifact_id"], r
    status, body, headers = req("GET", f"/reports/{r['artifact_id']}.html", raw=True)
    assert status == 200
    assert b"<script>alert(1)</script>" not in body and b"&lt;script&gt;" in body
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"


def test_chat_page_has_nonce_csp_and_no_inline_handlers():
    conn = HTTPConnection("127.0.0.1", 8081, timeout=5)
    conn.request("GET", "/")
    resp = conn.getresponse()
    body = resp.read().decode()
    csp = resp.getheader("Content-Security-Policy")
    conn.close()
    nonce = csp.split("nonce-")[1].split("'")[0]
    assert f'nonce="{nonce}"' in body and "innerHTML" not in body and "onclick" not in body


def test_params_must_be_object():
    status, d, _ = req("POST", "/tool-request", {"user": "u", "role": "analyst", "tool": "file_triage",
                                                  "target_host": "", "target_port": None, "params": "x"})
    assert status == 400


def test_viewer_cannot_analyze():
    d = chat("analyze samples/auth.log", role="viewer")
    assert d["decision"] == "deny"


def test_summary_endpoint_feeds_the_dashboard():
    chat("analyze samples/auth.log")
    status, d, _ = req("GET", "/summary")
    assert status == 200
    assert d["totals"]["critical"] >= 1 and d["top_findings"][0]["severity"] == "critical"
    assert d["audit"]["valid"] is True
    assert any(t["name"] == "log_analyze" for t in d["tools"])
    assert all(set(r) == {"id", "tool", "summary", "created_at"} for r in d["results"])


def test_dashboard_page_uses_safe_dom_only():
    conn = HTTPConnection("127.0.0.1", 8081, timeout=5)
    conn.request("GET", "/")
    body = conn.getresponse().read().decode()
    conn.close()
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "onclick="):
        assert bad not in body


def test_summary_has_risk_score_and_audit_log_view():
    chat("analyze samples/auth.log")
    d = req("GET", "/summary")[1]
    assert 0 < d["risk"]["score"] <= 100 and d["risk"]["label"].endswith("risk")
    status, log, _ = req("GET", "/audit-log")
    assert status == 200 and log["entries"] and set(log["entries"][0]) == {"timestamp", "event", "decision", "tool", "user", "role"}
