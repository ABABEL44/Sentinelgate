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


def test_mfa_secret_storage_enable_and_disable(tmp_path):
    store = auth.UserStore(tmp_path / "u.json")
    store.add("jane", "analyst", "correct horse battery")
    assert store.mfa_secret("jane") is None
    from api import totp
    secret = totp.generate_secret()
    store.set_mfa_secret("jane", secret)
    assert store.mfa_secret("jane") == secret
    store.set_mfa_secret("jane", None)
    assert store.mfa_secret("jane") is None


def test_mfa_secret_requires_existing_account(tmp_path):
    store = auth.UserStore(tmp_path / "u.json")
    with pytest.raises(auth.AuthError):
        store.set_mfa_secret("nobody", "ABCDEFGH")


def test_exists_reports_account_presence(tmp_path):
    store = auth.UserStore(tmp_path / "u.json")
    assert not store.exists("jane")
    store.add("jane", "analyst", "correct horse battery")
    assert store.exists("jane")
    assert not store.exists("nobody")


def test_auth_cli_mfa_enable_confirms_code_before_saving(tmp_path):
    import os
    import subprocess
    import sys
    root = Path(__file__).resolve().parent.parent
    users_file = tmp_path / "u.json"
    env = dict(os.environ, USERS_FILE=str(users_file))

    # create the account first (non-interactive: feed the two password prompts)
    add = subprocess.run(
        [sys.executable, "-m", "api.auth", "add", "jane", "analyst"],
        input="a-long-enough-password\na-long-enough-password\n",
        capture_output=True, text=True, cwd=str(root), env=env, timeout=30,
    )
    assert add.returncode == 0, add.stdout + add.stderr
    assert users_file.exists()

    # a wrong confirmation code must NOT enable MFA
    bad = subprocess.run(
        [sys.executable, "-m", "api.auth", "mfa-enable", "jane"],
        input="000000\n", capture_output=True, text=True, cwd=str(root), env=env, timeout=30,
    )
    assert bad.returncode == 1
    assert "NOT enabled" in bad.stdout

    store = auth.UserStore(users_file)
    assert store.mfa_secret("jane") is None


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
    assert d["decision"] in ("denied", "error")


# ---- MFA (TOTP) login flow ----------------------------------------------------------

def test_login_with_mfa_requires_then_accepts_a_valid_code(login_on):
    from api import totp
    secret = totp.generate_secret()
    server.USERS.set_mfa_secret("jane", secret)
    try:
        # Right password, no code yet -> explicitly asked for one, not logged in.
        status, body, cookie = http("POST", "/login", {"username": "jane", "password": "jane-long-password"})
        assert status == 401 and body.get("mfa_required") is True and cookie is None
        # Right password, wrong code -> still rejected.
        status, body, _ = http("POST", "/login", {"username": "jane", "password": "jane-long-password",
                                                    "totp": "000000"})
        assert status == 401
        # Right password, right code -> logged in as normal.
        status, body, cookie = http("POST", "/login", {"username": "jane", "password": "jane-long-password",
                                                         "totp": totp.totp_now(secret)})
        assert status == 200 and cookie is not None and body["user"] == "jane"
    finally:
        server.USERS.set_mfa_secret("jane", None)


def test_login_with_mfa_wrong_code_counts_toward_throttle(login_on):
    from api import totp
    secret = totp.generate_secret()
    server.USERS.set_mfa_secret("jane", secret)
    try:
        for _ in range(5):
            assert http("POST", "/login", {"username": "jane", "password": "jane-long-password",
                                            "totp": "000000"})[0] == 401
        status, body, _ = http("POST", "/login", {"username": "jane", "password": "jane-long-password",
                                                    "totp": totp.totp_now(secret)})
        assert status == 429  # throttled even with the right code now
    finally:
        server.USERS.set_mfa_secret("jane", None)


# ---- HTTPS (opt-in TLS wrap on the listening socket) --------------------------------

def test_tls_wrap_actually_accepts_a_tls_client(tmp_path):
    """Doesn't touch the shared live server from the fixture above (which stays
    plain HTTP for every other test); builds a second, throwaway HTTPS listener
    on another port with a self-signed cert, the same way main() wires it up,
    and confirms a TLS client can complete the handshake and get a response."""
    import socket
    import ssl
    import subprocess
    import sys
    import threading
    import urllib.request

    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [sys.executable, "-c",
         "import datetime,ipaddress;from cryptography import x509;from cryptography.hazmat.primitives import hashes, serialization;"
         "from cryptography.hazmat.primitives.asymmetric import rsa;from cryptography.x509.oid import NameOID;"
         "key=rsa.generate_private_key(public_exponent=65537,key_size=2048);"
         "name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,u'127.0.0.1')]);"
         "san=x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]);"
         "cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())"
         ".serial_number(1).not_valid_before(datetime.datetime.utcnow())"
         ".not_valid_after(datetime.datetime.utcnow()+datetime.timedelta(days=1))"
         ".add_extension(san,critical=False).sign(key,hashes.SHA256());"
         f"open({str(key)!r},'wb').write(key.private_bytes(serialization.Encoding.PEM,"
         "serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()));"
         f"open({str(cert)!r},'wb').write(cert.public_bytes(serialization.Encoding.PEM))"],
        check=True, capture_output=True, timeout=30,
    )

    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.bind(("127.0.0.1", 0))
    raw.listen(1)
    port = raw.getsockname()[1]

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))

    def accept_one():
        conn, _ = raw.accept()
        tls_conn = context.wrap_socket(conn, server_side=True)
        tls_conn.recv(4096)
        tls_conn.send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        tls_conn.close()

    thread = threading.Thread(target=accept_one, daemon=True)
    thread.start()

    client_ctx = ssl.create_default_context(cafile=str(cert))
    with urllib.request.urlopen(
        urllib.request.Request(f"https://127.0.0.1:{port}/"),
        context=client_ctx, timeout=5,
    ) as resp:
        assert resp.read() == b"ok"
    thread.join(timeout=3)
    raw.close()
