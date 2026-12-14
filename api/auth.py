"""Real user accounts for the local API.

* Passwords are stored only as salted scrypt hashes (never in plain text).
* After login the server keeps a random session token and sends it as an
  HttpOnly, SameSite=Strict cookie. The role comes from the account, so a
  client can no longer claim to be a lead_analyst.
* Repeated wrong passwords are throttled.

Create the first account (this also turns login on):

    python -m api.auth add jane analyst
    python -m api.auth add boss lead_analyst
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

ROOT = Path(__file__).resolve().parent.parent
ROLES = ("analyst", "lead_analyst", "viewer")
USERNAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,31}$")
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

    def add(self, username: str, role: str, password: str) -> None:
        if not USERNAME_RE.match(username):
            raise AuthError("Username: 2-32 chars, lowercase letters, digits, _ . -, starting with a letter")
        if role not in ROLES:
            raise AuthError(f"Role must be one of: {', '.join(ROLES)}")
        if len(password) < MIN_PASSWORD:
            raise AuthError(f"Password must be at least {MIN_PASSWORD} characters")
        with self._lock:
            users = self._load()
            salt = secrets.token_bytes(16)
            users[username] = {"role": role, "salt": salt.hex(), "hash": _hash(password, salt)}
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


def main(argv: list[str]) -> int:
    if len(argv) != 4 or argv[1] != "add":
        print("usage: python -m api.auth add <username> <analyst|lead_analyst|viewer>")
        return 2
    password = getpass.getpass("Password (min 10 characters): ")
    if password != getpass.getpass("Repeat password: "):
        print("Passwords do not match.")
        return 1
    try:
        UserStore().add(argv[2], argv[3], password)
    except AuthError as exc:
        print(f"Error: {exc}")
        return 1
    print(f"Saved user '{argv[2]}' ({argv[3]}). Login is now required for the API.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
