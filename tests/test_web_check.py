import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from analysis import web_findings
from tests.test_workflows import env, call, SCAN  # noqa: F401
from tool_router import router, workflows

ROOT = Path(__file__).resolve().parent.parent


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"Disallow: /admin" if self.path == "/robots.txt" else b"<html>Index of /</html>"
        self.send_response(200)
        self.send_header("Server", "Werkzeug/2.0.1 Python/3.9")
        self.send_header("Set-Cookie", "sid=abc; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def test_real_script_against_local_server_and_findings():
    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        out = subprocess.run([sys.executable, str(ROOT / "sandbox" / "web_check.py"), "--target", "127.0.0.1",
                              "--port", str(httpd.server_address[1])], capture_output=True, text=True, timeout=30)
    finally:
        httpd.shutdown()
    assert out.returncode == 0, out.stderr
    findings = web_findings.findings_from_web(web_findings.parse(out.stdout))
    titles = " | ".join(f["title"] for f in findings)
    for expected in ("Content-Security-Policy", "reveals its version", "Cookie without httponly and samesite",
                     "Directory listing", "robots.txt"):
        assert expected in titles, titles


def test_script_rejects_bad_target():
    out = subprocess.run([sys.executable, str(ROOT / "sandbox" / "web_check.py"), "--target", "a;b", "--port", "80"],
                         capture_output=True, text=True)
    assert out.returncode != 0


def test_parse_rejects_garbage_and_csp_frame_ancestors():
    assert web_findings.parse("nope") is None and web_findings.parse("[1]") is None
    data = {"target": "t", "port": 1, "root": {"status": 200, "headers": [["Content-Security-Policy", "frame-ancestors 'none'"]]}}
    titles = [f["title"] for f in web_findings.findings_from_web(data)]
    assert not any("clickjacking" in t for t in titles)
    err = web_findings.findings_from_web({"target": "t", "port": 1, "root": {"error": "boom"}})
    assert err[0]["severity"] == "info"


def test_web_check_through_router_and_assessment(env, monkeypatch):  # noqa: F811
    engine, queue, store, scan, tmp = env
    page = json.dumps({"target": "10.50.0.12", "port": 8080,
                       "root": {"status": 200, "headers": [["Server", "Werkzeug/3.0.1"]], "body_sample": "hi"},
                       "robots": {"status": 404}})
    monkeypatch.setitem(router.ADAPTERS, "web_check", lambda request: page)
    nikto_report = "+ Target IP: 10.50.0.12\n+ /admin/: Admin login page/section found.\n"
    dir_page = json.dumps({"target": "10.50.0.12", "port": 8080,
                           "results": [{"path": "/.git/HEAD", "status": 200, "content_type": "text/plain"}]})
    monkeypatch.setitem(router.ADAPTERS, "nikto", lambda request: nikto_report)
    monkeypatch.setitem(router.ADAPTERS, "dir_enum", lambda request: dir_page)
    out = call(engine, queue, "analyst", "web_check", host="10.50.0.12", port=8080)
    assert out["artifact_id"] and "finding(s)" in out["output"]
    assert call(engine, queue, "analyst", "web_check", host="8.8.8.8", port=80)["decision"] == "deny"
    result = workflows.run_assessment(engine, queue, user="u", role="analyst", host="10.50.0.12", port=8080)
    assert [s["step"] for s in result["steps"]] == ["scan", "vulnerability assessment", "web check",
                                                    "directory scan", "nikto scan", "gobuster scan",
                                                    "remediation plan", "report"]
    report_md = store.get(result["report_id"])["data"]["markdown"]
    assert "Web hardening" in report_md
    assert "Admin login page" in report_md and ".git/HEAD" in report_md
