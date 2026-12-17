"""
tls_check.py

Runs INSIDE the toolrunner sandbox container. Connects to the target with a
normal TLS handshake (the same thing a browser does when you open an https
URL) and reports what the server offered: certificate details and whether it
still accepts old, deprecated protocol versions. It sends no exploit
payloads and performs no attack; it only observes what a standard client
sees.
"""

import argparse
import ipaddress
import json
import re
import socket
import ssl
from datetime import datetime, timezone

HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
TIMEOUT = 6
LEGACY_PROTOCOLS = [
    ("SSLv3", getattr(ssl, "TLSVersion", None) and ssl.TLSVersion.SSLv3 if hasattr(ssl.TLSVersion, "SSLv3") else None),
    ("TLSv1", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
]


def _parse_der_cert(der: bytes) -> dict:
    """Parse a raw (DER) certificate independent of trust status.

    getpeercert() (the dict form) only returns data once the chain has been
    validated, so with verify_mode=CERT_NONE — needed here so an untrusted or
    self-signed cert doesn't abort the connection — it comes back empty.
    Parsing the DER bytes ourselves lets us still report subject/issuer/
    expiry/SANs for exactly the untrusted certificates we most want findings
    about.
    """
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.x509.oid import NameOID

    cert = x509.load_der_x509_certificate(der, default_backend())

    def _name_dict(name: x509.Name) -> dict:
        out = {}
        for attr in name:
            key = {NameOID.COMMON_NAME: "commonName", NameOID.ORGANIZATION_NAME: "organizationName",
                   NameOID.COUNTRY_NAME: "countryName"}.get(attr.oid, attr.oid._name)
            out[key] = attr.value
        return out

    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    not_before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before
    not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after
    if not_before.tzinfo is None:
        not_before = not_before.replace(tzinfo=timezone.utc)
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
    return {
        "subject": _name_dict(cert.subject),
        "issuer": _name_dict(cert.issuer),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "subject_alt_names": list(sans),
    }


def default_handshake(host: str, port: int) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we report trust issues ourselves; connecting must not fail on them
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            cipher = tls.cipher()
            result = {"protocol": tls.version(), "cipher": cipher[0] if cipher else None,
                      "subject": {}, "issuer": {}, "not_before": None, "not_after": None, "subject_alt_names": []}
            if der:
                try:
                    result.update(_parse_der_cert(der))
                except Exception:
                    pass  # keep the handshake info even if the cert can't be parsed
            return result


def legacy_probe(host: str, port: int, version) -> bool:
    """True if the server still completes a handshake at this old version."""
    if version is None:
        return False
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (ssl.SSLError, OSError, ValueError):
        return False


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--port", required=True, type=int)
    args = parser.parse_args()
    if not HOST_RE.match(args.target):
        raise SystemExit("invalid target")
    try:
        ipaddress.ip_address(args.target)
    except ValueError:
        pass
    out = {"target": args.target, "port": args.port}
    try:
        out["handshake"] = default_handshake(args.target, args.port)
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"[:200]
        print(json.dumps(out))
        return
    out["legacy_accepted"] = [name for name, version in LEGACY_PROTOCOLS if legacy_probe(args.target, args.port, version)]
    print(json.dumps(out))


if __name__ == "__main__":
    main()
