"""Real user accounts for the local API.

* Passwords are stored only as salted scrypt hashes (never in plain text).
* After login the server keeps a random session token and sends it as an
  HttpOnly, SameSite=Strict cookie (also marked Secure when the API is
  serving over HTTPS — see api/server.py and the README). The role comes
  from the account, so a client can no longer claim to be a lead_analyst.
* Repeated wrong passwords (and wrong/missing MFA codes) are throttled.
* MFA (TOTP, RFC 6238) is optional per account and off by default; enable
  it with the `mfa-enable` command below once the account exists.

Create the first account (this also turns login on):

    python -m api.auth add jane analyst
    python -m api.auth add boss lead_analyst

An account belongs to one tenant (organization); accounts for different
tenants see completely separate scope, findings and audit history (see
api/tenancy.py). Every account is "default" unless you say otherwise:

    python -m api.auth add jane analyst --tenant acme-corp

Add TOTP-based MFA to an existing account (scan the printed otpauth:// URI
with an authenticator app, or enter the secret manually):

    python -m api.auth mfa-enable jane
    python -m api.auth mfa-disable jane
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
from pathlib import Path

from api import totp

ROOT = Path(__file__).resolve().parent.parent
ROLES = ("analyst", "lead_analyst", "viewer")
USERNAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,31}$")
TENANT_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")
MIN_PASSWORD = 10
SESSION_SECONDS = 8 * 3600
MAX_FAILURES, FAIL_WINDOW = 5, 300
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}


class AuthError(ValueError):
    pass


def _hash(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT).hex()


def users_path() -> Path:
    return Path(os.environ.get("USERS_FILE") or ROOT / "data" / "users.json")


class UserStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path else users_path()
        self._lock = threading.Lock()

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def enabled(self) -> bool:
        """Login is required as soon as at least one account exists."""
        return bool(self._load())

    def exists(self, username: str) -> bool:
        return isinstance(username, str) and username in self._load()

    def add(self, username: str, role: str, password: str, tenant_id: str = "default") -> None:
        if not USERNAME_RE.match(username):
            raise AuthError("Username: 2-32 chars, lowercase letters, digits, _ . -, starting with a letter")
        if role not in ROLES:
            raise AuthError(f"Role must be one of: {', '.join(ROLES)}")
        if len(password) < MIN_PASSWORD:
            raise AuthError(f"Password must be at least {MIN_PASSWORD} characters")
        if not isinstance(tenant_id, str) or not TENANT_ID_RE.match(tenant_id):
            raise AuthError("Tenant id: 2-48 chars, lowercase letters, digits, _ or -, starting with a letter")
        with self._lock:
            users = self._load()
            salt = secrets.token_bytes(16)
            users[username] = {"role": role, "salt": salt.hex(), "hash": _hash(password, salt),
                               "tenant_id": tenant_id}
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temp = self.path.with_suffix(".tmp")
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as handle:
                json.dump(users, handle, indent=1)
            os.replace(temp, self.path)

    def verify(self, username: str, password: str) -> str | None:
        """Return the role if the password is right, else None (same work either way)."""
        record = self._load().get(username) if isinstance(username, str) else None
        salt = bytes.fromhex(record["salt"]) if record else b"\0" * 16
        candidate = _hash(password if isinstance(password, str) else "", salt)
        expected = record["hash"] if record else "0" * 64
        if hmac.compare_digest(candidate, expected) and record:
            return record["role"] if record["role"] in ROLES else None
        return None

    def tenant_of(self, username: str) -> str:
        """The organization this account belongs to ("default" for accounts
        created before multi-tenant support existed, or if none was given)."""
        record = self._load().get(username) if isinstance(username, str) else None
        tenant_id = record.get("tenant_id") if record else None
        return tenant_id if isinstance(tenant_id, str) and tenant_id else "default"

    def mfa_secret(self, username: str) -> str | None:
        """The account's TOTP secret, or None if MFA isn't enabled for it."""
        record = self._load().get(username) if isinstance(username, str) else None
        secret = record.get("mfa_secret") if record else None
        return secret if isinstance(secret, str) and secret else None

    def set_mfa_secret(self, username: str, secret: str | None) -> None:
        """Enable (secret given) or disable (secret=None) MFA for an existing account."""
        with self._lock:
            users = self._load()
            if username not in users:
                raise AuthError(f"No such account: {username}")
            if secret:
                users[username]["mfa_secret"] = secret
            else:
                users[username].pop("mfa_secret", None)
            temp = self.path.with_suffix(".tmp")
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as handle:
                json.dump(users, handle, indent=1)
            os.replace(temp, self.path)


class Sessions:
    def __init__(self) -> None:
        self._sessions: dict[str, tuple[str, str, float]] = {}
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def throttled(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            recent = [t for t in self._failures.get(key, []) if now - t < FAIL_WINDOW]
            self._failures[key] = recent
            return len(recent) >= MAX_FAILURES

    def record_failure(self, key: str) -> None:
        with self._lock:
            self._failures.setdefault(key, []).append(time.time())

    def create(self, user: str, role: str) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            now = time.time()
            self._sessions = {t: s for t, s in self._sessions.items() if s[2] > now}
            self._sessions[token] = (user, role, now + SESSION_SECONDS)
        return token

    def lookup(self, token: str | None) -> tuple[str, str] | None:
        if not token:
            return None
        with self._lock:
            entry = self._sessions.get(token)
            if entry and entry[2] > time.time():
                return entry[0], entry[1]
            self._sessions.pop(token, None)
        return None

    def destroy(self, token: str | None) -> None:
        with self._lock:
            self._sessions.pop(token or "", None)


def parse_cookie(header: str | None, name: str = "session") -> str | None:
    for part in (header or "").split(";"):
        key, _, value = part.strip().partition("=")
        if key == name and re.fullmatch(r"[A-Za-z0-9_-]{20,100}", value):
            return value
    return None


def _cmd_add(argv: list[str]) -> int:
    rest = argv[2:]
    tenant_id = "default"
    if "--tenant" in rest:
        i = rest.index("--tenant")
        if i + 1 >= len(rest):
            print("usage: python -m api.auth add <username> <analyst|lead_analyst|viewer> [--tenant <tenant_id>]")
            return 2
        tenant_id = rest[i + 1]
        rest = rest[:i] + rest[i + 2:]
    if len(rest) != 2:
        print("usage: python -m api.auth add <username> <analyst|lead_analyst|viewer> [--tenant <tenant_id>]")
        return 2
    username, role = rest
    password = getpass.getpass("Password (min 10 characters): ")
    if password != getpass.getpass("Repeat password: "):
        print("Passwords do not match.")
        return 1
    try:
        UserStore().add(username, role, password, tenant_id=tenant_id)
    except AuthError as exc:
        print(f"Error: {exc}")
        return 1
    tenant_note = f" in tenant '{tenant_id}'" if tenant_id != "default" else ""
    print(f"Saved user '{username}' ({role}){tenant_note}. Login is now required for the API.")
    return 0


def _cmd_mfa_enable(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: python -m api.auth mfa-enable <username>")
        return 2
    username = argv[2]
    store = UserStore()
    if not store.exists(username):
        print(f"Error: no such account: {username} (create it first with 'add')")
        return 1
    secret = totp.generate_secret()
    print("Scan this with an authenticator app (Google Authenticator, Authy, etc.):")
    print(f"  {totp.provisioning_uri(secret, username=username)}")
    print(f"Or enter this secret manually: {secret}")
    code = input("Enter the 6-digit code from the app to confirm it's set up correctly: ").strip()
    if not totp.verify(secret, code):
        print("Error: that code didn't match — MFA was NOT enabled. Try again.")
        return 1
    store.set_mfa_secret(username, secret)
    print(f"MFA is now required for '{username}' on every login.")
    return 0


def _cmd_mfa_disable(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: python -m api.auth mfa-disable <username>")
        return 2
    username = argv[2]
    try:
        UserStore().set_mfa_secret(username, None)
    except AuthError as exc:
        print(f"Error: {exc}")
        return 1
    print(f"MFA disabled for '{username}'.")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "add":
        return _cmd_add(argv)
    if len(argv) >= 2 and argv[1] == "mfa-enable":
        return _cmd_mfa_enable(argv)
    if len(argv) >= 2 and argv[1] == "mfa-disable":
        return _cmd_mfa_disable(argv)
    print("usage:")
    print("  python -m api.auth add <username> <analyst|lead_analyst|viewer> [--tenant <tenant_id>]")
    print("  python -m api.auth mfa-enable <username>")
    print("  python -m api.auth mfa-disable <username>")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
