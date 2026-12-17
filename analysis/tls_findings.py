"""Classify the results of sandbox/tls_check.py into findings."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from analysis.common import clip, make_finding, number_findings

WARN_DAYS = 30


def findings_from_tls(data: dict[str, Any]) -> list[dict[str, Any]]:
    host = f"{data.get('target', '?')}:{data.get('port', '?')}"
    if "error" in data:
        return number_findings([make_finding(
            title=f"TLS connection to {host} failed", severity="info", category="tls", source="tls_check",
            target=host, detail=clip(data["error"], 200), confidence="high")], "S")

    out = []
    handshake = data.get("handshake", {})
    for name in data.get("legacy_accepted", []):
        out.append(make_finding(
            title=f"{host} still accepts {name}", severity="high" if name == "SSLv3" else "medium",
            category="tls", source="tls_check", target=host,
            detail=f"{name} is deprecated and has known weaknesses.",
            recommendation=f"Disable {name} in the web server's TLS configuration.",
            confidence="high", remediation={"kind": "disable_legacy_tls", "protocol": name}))

    not_after = handshake.get("not_after")
    if not_after:
        try:
            days = (datetime.fromisoformat(not_after) - datetime.now(timezone.utc)).days
            if days < 0:
                out.append(make_finding(
                    title=f"TLS certificate for {host} has expired", severity="critical", category="tls",
                    source="tls_check", target=host, detail=f"Expired {-days} day(s) ago ({not_after}).",
                    confidence="high", recommendation="Renew the certificate immediately."))
            elif days < WARN_DAYS:
                out.append(make_finding(
                    title=f"TLS certificate for {host} expires soon", severity="medium", category="tls",
                    source="tls_check", target=host, detail=f"Expires in {days} day(s) ({not_after}).",
                    confidence="high", recommendation="Renew the certificate before it expires."))
        except ValueError:
            pass

    subject = handshake.get("subject", {})
    issuer = handshake.get("issuer", {})
    if subject and subject == issuer:
        out.append(make_finding(
            title=f"TLS certificate for {host} is self-signed", severity="low", category="tls",
            source="tls_check", target=host,
            detail="Browsers and clients will not trust this certificate by default.",
            confidence="medium", recommendation="Use a certificate from a trusted CA for anything beyond internal testing."))

    names = handshake.get("subject_alt_names") or []
    target_name = data.get("target", "")
    if names and target_name not in names and not any(
            n.startswith("*.") and target_name.endswith(n[1:]) for n in names):
        out.append(make_finding(
            title=f"TLS certificate for {host} does not match the hostname", severity="medium", category="tls",
            source="tls_check", target=host, detail=f"Certificate covers {', '.join(names[:5])}.",
            confidence="medium", recommendation="Issue a certificate that covers this hostname."))

    return number_findings(out, "S")
