import json
import os
import time
from http.client import HTTPConnection
from pathlib import Path

import pytest

import api.server as server
from api import auth
from policy_engine import ToolRequest
from tool_router import router
from tests.test_workflows import env  # noqa: F401  (fixture reuse)


def test_password_is_hashed_and_verified(tmp_path):
    store = auth.UserStore(tmp_path / "u.json")
    store.add("jane", "analyst", "correct horse battery")
    raw = (tmp_path / "u.json").read_text()
    assert "correct horse" not in raw and "scrypt" not in raw
    assert oct((tmp_path / "u.json").stat().st_mode & 0o777) == "0o600"
    assert store.verify("jane", "correct horse battery") == "analyst"
    assert store.verify("jane", "wrong password!!") is None
    assert store.verify("nobody", "correct horse battery") is None
    assert store.verify("jane", None) is None


@pytest.mark.parametrize("name,role,pw", [("J", "analyst", "x" * 12), ("jane", "root", "x" * 12),
                                          ("jane", "analyst", "short"), ("../x", "analyst", "x" * 12)])
def test_bad_accounts_rejected(tmp_path, name, role, pw):
    with pytest.raises(auth.AuthError):
        auth.UserStore(tmp_path / "u.json").add(name, role, pw)


def test_login_disabled_until_first_user(tmp_path):
    store = auth.UserStore(tmp_path / "u.json")
    assert not store.enabled()
    store.add("jane", "analyst", "x" * 12)
    assert store.enabled()


def test_session_expiry_and_cookie_parsing(monkeypatch):
    sessions = auth.Sessions()
    token = sessions.create("jane", "analyst")
    assert sessions.lookup(token) == ("jane", "analyst")
    sessions.destroy(token)
    assert sessions.lookup(token) is None
    monkeypatch.setattr(auth, "SESSION_SECONDS", -1)
    assert auth.Sessions().lookup(auth.Sessions().create("a", "analyst")) is None
    assert auth.parse_cookie("a=1; session=" + "A" * 30) == "A" * 30
    assert auth.parse_cookie("session=bad value") is None


def test_pending_approvals_survive_restart(tmp_path):
    path = tmp_path / "approvals.json"
    queue = router.ApprovalQueue(path)
    request = ToolRequest("u", "lead_analyst", "remediation_apply", [], "", None, {"artifact_ids": ["a" * 32]})
    queue.enqueue("r1", request, "2026-12-14T00:00:00+00:00")
    again = router.ApprovalQueue(path)
    assert again.get("r1").request == request
    again.remove("r1")
    assert router.ApprovalQueue(path).pending() == {}
    path.write_text("{not json")
    assert router.ApprovalQueue(path).pending() == {}  # corrupt file fails closed


def test_nobody_approves_their_own_request(env):  # noqa: F811
    from tests.test_workflows import call
    from tool_router import workflows
    engine, queue, store, scan, tmp = env
    result = workflows.run_assessment(engine, queue, user="u", role="analyst", host="10.50.0.12", port=8080)
    pending = router.handle_request(ToolRequest("boss", "lead_analyst", "remediation_apply", [], "", None,
                                                {"artifact_ids": [result["plan_id"]]}), engine, queue)
    own = router.approve_request(pending["request_id"], "boss", "lead_analyst", engine, queue)
    assert own["decision"] == "denied" and "own" in own["reason"]
    ok = router.approve_request(pending["request_id"], "other", "lead_analyst", engine, queue)
    assert ok["decision"] == "approved_and_executed"


# ---- live API with login turned on -------------------------------------------------

def http(method, path, payload=None, cookie=None):
    conn = HTTPConnection("127.0.0.1", 8081, timeout=5)
    headers = {"Cookie": cookie} if cookie else {}
    body = None
    if payload is not None:
        body = json.dumps(payload)
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read() or b"{}")
    set_cookie = resp.getheader("Set-Cookie")
    conn.close()
    return resp.status, data, set_cookie


@pytest.fixture()
def login_on(tmp_path, monkeypatch):
    monkeypatch.setattr(server.USERS, "path", tmp_path / "users.json")
    server.USERS.add("jane", "analyst", "jane-long-password")
    server.USERS.add("viewer1", "viewer", "viewer-long-password")
    monkeypatch.setattr(server, "SESSIONS", auth.Sessions())


def test_api_requires_login_and_ignores_claimed_role(login_on):
    assert http("GET", "/artifacts")[0] == 401
    assert http("GET", "/whoami")[1]["login_required"] is True
    assert http("POST", "/chat", {"user": "x", "role": "lead_analyst", "message": "help"})[0] == 401
    status, body, cookie = http("POST", "/login", {"username": "jane", "password": "jane-long-password"})
    assert status == 200 and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    session = cookie.split(";")[0]
    # The client claims lead_analyst but the account is an analyst.
    status, d, _ = http("POST", "/tool-request", {"user": "x", "role": "lead_analyst", "tool": "remediation_apply",
                        "target_host": "", "target_port": None, "params": {"artifact_ids": ["a" * 32]}}, session)
    assert d["role"] == "analyst" and d["user"] == "jane" and d["decision"] == "deny"


def test_wrong_password_and_throttle(login_on):
    for _ in range(5):
        assert http("POST", "/login", {"username": "jane", "password": "nope-nope-nope"})[0] == 401
    assert http("POST", "/login", {"username": "jane", "password": "jane-long-password"})[0] == 429


def test_viewer_account_cannot_analyze_and_logout_works(login_on):
    _, _, cookie = http("POST", "/login", {"username": "viewer1", "password": "viewer-long-password"})
    session = cookie.split(";")[0]
    assert http("POST", "/chat", {"message": "analyze samples/auth.log"}, session)[1]["decision"] == "deny"
    http("POST", "/logout", {}, session)
    assert http("GET", "/artifacts", cookie=session)[0] == 401


def test_approve_needs_a_lead_session(login_on):
    _, _, cookie = http("POST", "/login", {"username": "jane", "password": "jane-long-password"})
    status, d, _ = http("POST", "/approve", {"request_id": "nope"}, cookie.split(";")[0])
    assert status == 200
    assert d["decision"] == "denied"
    assert "not authorized" in d["reason"]
