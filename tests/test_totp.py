"""Tests for api/totp.py: the pure-stdlib RFC 6238 TOTP implementation used
for optional per-account MFA."""

from api import totp


def test_generate_secret_is_random_and_base32():
    a, b = totp.generate_secret(), totp.generate_secret()
    assert a != b
    assert all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in a)


def test_totp_now_and_verify_round_trip():
    secret = totp.generate_secret()
    code = totp.totp_now(secret)
    assert code is not None and len(code) == 6 and code.isdigit()
    assert totp.verify(secret, code)


def test_verify_rejects_wrong_code_and_tolerates_clock_drift():
    secret = totp.generate_secret()
    now = 1_700_000_000.0
    current = totp.totp_now(secret, at=now)
    assert totp.verify(secret, current, at=now)
    # one step (30s) either side is accepted by default (window=1)
    assert totp.verify(secret, current, at=now + 25)
    # far outside the window is rejected
    assert not totp.verify(secret, current, at=now + 600)
    wrong = "000000" if current != "000000" else "111111"
    assert not totp.verify(secret, wrong, at=now)


def test_verify_rejects_malformed_input():
    secret = totp.generate_secret()
    assert not totp.verify(secret, "")
    assert not totp.verify(secret, None)
    assert not totp.verify(secret, "12345")      # too short
    assert not totp.verify(secret, "abcdef")     # not digits
    assert not totp.verify("", "123456")
    assert not totp.verify(None, "123456")


def test_provisioning_uri_contains_secret_and_label():
    secret = totp.generate_secret()
    uri = totp.provisioning_uri(secret, username="jane")
    assert uri.startswith("otpauth://totp/")
    assert secret in uri
    assert "jane" in uri
    assert "issuer=secure-ai-cyber-assistant" in uri
