import json
import os
import stat
from pathlib import Path

import pytest

from policy_engine import PolicyEngine, ToolRequest
from tool_router import router, workflows
from tool_router.artifacts import ArtifactStore

ROOT = Path(__file__).resolve().parent.parent
SCAN = """Starting Nmap 7.94
Nmap scan report for 10.50.0.12
Host is up.
PORT     STATE SERVICE VERSION
8080/tcp open  http    Werkzeug httpd 2.0.1 (Python 3.9.2)
22/tcp   open  ssh     OpenSSH 8.5p1 Ubuntu
23/tcp   open  telnet  Linux telnetd
"""
FIXED_SCAN = """Nmap scan report for 10.50.0.12
PORT     STATE SERVICE VERSION
8080/tcp open  http    Werkzeug httpd 3.0.3 (Python 3.11)
22/tcp   open  ssh     OpenSSH 9.8p1 Ubuntu
"""


@pytest.fixture()
def env(tmp_path, monkeypatch):
    class Attestor:
        def attest(self):
            return None

    monkeypatch.setattr(router, "DockerSandboxAttestor", Attestor)
    store = ArtifactStore(tmp_path / "artifacts")
    monkeypatch.setattr(router, "ARTIFACT_STORE", store)
    monkeypatch.setattr(router.AUDIT, "log_path", tmp_path / "audit.log")
    monkeypatch.setenv("APPROVED_CHANGES_DIR", str(tmp_path / "approved"))
    scan = {"text": SCAN}
    monkeypatch.setitem(router.ADAPTERS, "nmap", lambda request: scan["text"])
    engine = PolicyEngine(ROOT / "policy" / "policy.yaml", ROOT / "policy" / "policy.schema.json")
    return engine, router.ApprovalQueue(), store, scan, tmp_path


def call(engine, queue, role, tool, **kw):
    return router.handle_request(
        ToolRequest(user="u", role=role, tool=tool, flags=kw.pop("flags", []),
                    target_host=kw.pop("host", ""), target_port=kw.pop("port", None),
                    params=kw.pop("params", {})), engine, queue)


def test_full_assessment_workflow(env):
    engine, queue, store, scan, tmp = env
    result = workflows.run_assessment(engine, queue, user="u", role="analyst", host="10.50.0.12", port=8080)
    assert result["ok"], result["steps"]
    report = store.get(result["report_id"])["data"]
    assert "CVE-2024-6387" in report["markdown"] and "Restrict telnet" in report["markdown"]
    assert "<script" not in report["html"]
    assert router.AUDIT.verify()[0]
    paths = workflows.export_report(result["report_id"], tmp / "rep")
    assert all(p.exists() for p in paths)


def test_out_of_scope_target_never_runs(env):
    engine, queue, store, scan, _ = env
    result = workflows.run_assessment(engine, queue, user="u", role="analyst", host="8.8.8.8", port=80)
    assert not result["ok"] and result["stopped_at"] == "scan"
    assert store.list() == []


def test_verification_shows_fixed_findings(env):
    engine, queue, store, scan, _ = env
    first = workflows.run_assessment(engine, queue, user="u", role="analyst", host="10.50.0.12", port=8080)
    scan["text"] = FIXED_SCAN
    second = workflows.run_assessment(engine, queue, user="u", role="analyst", host="10.50.0.12", port=8080,
                                      before_vuln_id=first["vuln_id"])
    verification = store.get(second["vuln_id"])["data"]["verification"]
    assert len(verification["resolved"]) >= 3
    assert verification["new"] == []


def test_derived_tool_rejects_wrong_or_fake_ids(env):
    engine, queue, store, scan, _ = env
    bad = call(engine, queue, "analyst", "vuln_assess", params={"artifact_ids": ["0" * 32]})
    assert bad["decision"] == "deny"
    assert call(engine, queue, "analyst", "vuln_assess", params={"artifact_ids": ["../../etc/passwd"]})["decision"] == "deny"
    log = call(engine, queue, "analyst", "log_analyze", params={"path": "samples/auth.log"})
    assert log["artifact_id"]
    wrong = call(engine, queue, "analyst", "vuln_assess", params={"artifact_ids": [log["artifact_id"]]})
    assert "cannot use" in wrong["output"]


def test_scope_is_rechecked_for_saved_scans(env):
    engine, queue, store, scan, _ = env
    first = workflows.run_assessment(engine, queue, user="u", role="analyst", host="10.50.0.12", port=8080)
    record = store.get(first["scan_id"])
    # Rewrite the stored target to something out of scope with a valid digest.
    path = store._path(record["id"])
    data = json.loads(path.read_text())
    data["target"] = {"host": "8.8.8.8", "port": 80}
    path.write_text(json.dumps(data))
    out = call(engine, queue, "analyst", "vuln_assess", params={"artifact_ids": [first["scan_id"]]})
    assert out["decision"] == "deny" and "no longer in scope" in out["reason"]
    assert out["output"] is None


def test_tampered_result_is_rejected(env):
    engine, queue, store, scan, _ = env
    first = workflows.run_assessment(engine, queue, user="u", role="analyst", host="10.50.0.12", port=8080)
    path = store._path(first["vuln_id"])
    data = json.loads(path.read_text())
    data["data"]["findings"] = []
    path.write_text(json.dumps(data))
    out = call(engine, queue, "analyst", "remediation_plan", params={"artifact_ids": [first["vuln_id"]]})
    assert out["decision"] == "deny" and "integrity" in out["reason"]


def test_evidence_traversal_is_denied_by_router(env):
    engine, queue, *_ = env
    for bad in ("../policy/policy.yaml", "/etc/passwd", "samples/../../README.md", "samples//auth.log"):
        out = call(engine, queue, "analyst", "file_triage", params={"path": bad})
        assert out["decision"] == "deny", bad


def test_remediation_apply_needs_lead_and_only_exports(env):
    engine, queue, store, scan, tmp = env
    result = workflows.run_assessment(engine, queue, user="u", role="analyst", host="10.50.0.12", port=8080)
    params = {"artifact_ids": [result["plan_id"]]}
    denied = call(engine, queue, "analyst", "remediation_apply", params=params)
    assert denied["decision"] == "deny"
    pending = call(engine, queue, "lead_analyst", "remediation_apply", params=params)
    assert pending["approval_required"] and not (tmp / "approved").exists()
    wrong = router.approve_request(pending["request_id"], "a", "analyst", engine, queue)
    assert wrong["decision"] == "denied"
    done = router.approve_request(pending["request_id"], "boss", "lead_analyst", engine, queue)
    assert done["decision"] == "approved_and_executed", done
    script = (tmp / "approved" / f"{pending['request_id']}.sh")
    text = script.read_text()
    assert "DRY_RUN" in text and "boss" in text
    assert not os.access(script, os.X_OK)  # exported, not executable
    assert stat.S_IMODE(script.stat().st_mode) == 0o640
    assert store.get(done["artifact_id"])["data"]["executed"] is False


def test_unlisted_and_disabled_tools_denied(env):
    engine, queue, *_ = env
    assert call(engine, queue, "analyst", "sqlmap", host="10.50.0.12", port=8080)["decision"] == "deny"
    assert call(engine, queue, "analyst", "rm", params={})["decision"] == "deny"
