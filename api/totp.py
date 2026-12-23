"""Pure-stdlib TOTP (RFC 6238) for optional per-account MFA.

No third-party dependency (such as pyotp) is added for this — TOTP is a
small, widely documented algorithm (HMAC-based one-time password, RFC 4226,
time-stepped per RFC 6238) and implementing it directly keeps the
dependency footprint of this project unchanged. Defaults (HMAC-SHA1,
30-second step, 6 digits) match what Google Authenticator, Authy and most
other TOTP apps use, so any of them can scan/enter the provisioning secret.

This module only computes and checks codes; it is deliberately not wired to
any network call or external service.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
import urllib.parse

STEP = 30            # seconds per time step
DIGITS = 6
SECRET_BYTES = 20    # 160 bits — the common authenticator-app default
_CODE_RE = re.compile(r"^\d{6}$")


def generate_secret() -> str:
    """A fresh random base32 secret (no padding) for provisioning a new device."""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode("ascii").rstrip("=")


def _normalize(secret: str) -> str:
    secret = (secret or "").strip().replace(" ", "").upper()
    return secret + "=" * (-len(secret) % 8)


def _hotp(secret: str, counter: int) -> str | None:
    try:
        key = base64.b32decode(_normalize(secret), casefold=True)
    except (ValueError, TypeError):
        return None
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF) % (10 ** DIGITS)
    return str(code).zfill(DIGITS)


def totp_now(secret: str, *, at: float | None = None) -> str | None:
    """The current (or given-time) 6-digit code for this secret. Mainly for
    the CLI's own confirmation step and tests; the server only verifies."""
    counter = int((at if at is not None else time.time()) // STEP)
    return _hotp(secret, counter)


def verify(secret: str, code: str, *, at: float | None = None, window: int = 1) -> bool:
    """True if `code` matches the secret at the current time step or within
    `window` steps either side (tolerates ordinary clock drift between the
    server and the person's phone). Constant-time comparison per candidate;
    always checks the same fixed number of candidates regardless of where
    (or whether) a match is found, so this does not leak timing about which
    step matched."""
    if not isinstance(code, str) or not _CODE_RE.match(code):
        return False
    if not isinstance(secret, str) or not secret:
        return False
    now = at if at is not None else time.time()
    counter = int(now // STEP)
    matched = False
    for offset in range(-window, window + 1):
        candidate = _hotp(secret, counter + offset)
        if candidate is not None and hmac.compare_digest(candidate, code):
            matched = True
    return matched


def provisioning_uri(secret: str, *, username: str, issuer: str = "secure-ai-cyber-assistant") -> str:
    """An otpauth:// URI an authenticator app can import (as a QR code or by
    pasting the link); also printed as plain text for manual entry."""
    label = urllib.parse.quote(f"{issuer}:{username}")
    query = urllib.parse.urlencode({
        "secret": secret, "issuer": issuer, "algorithm": "SHA1",
        "digits": DIGITS, "period": STEP,
    })
    return f"otpauth://totp/{label}?{query}"
