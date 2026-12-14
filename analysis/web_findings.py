"""Turn the raw output of sandbox/web_check.py into findings (runs outside the sandbox)."""

from __future__ import annotations

import json
import re
from typing import Any

from analysis.common import clip, make_finding, number_findings

_HEADERS = [
    ("content-security-policy", "medium", "No Content-Security-Policy header",
     "Without CSP the browser will run injected scripts (XSS has more impact)."),
    ("x-frame-options", "low", "No clickjacking protection (X-Frame-Options / frame-ancestors)",
     "Other sites can embed this page in a frame and trick users into clicking."),
    ("x-content-type-options", "low", "No X-Content-Type-Options: nosniff",
     "Browsers may guess content types and run uploaded files as scripts."),
    ("referrer-policy", "low", "No Referrer-Policy header",
     "Full URLs (which may contain tokens) can leak to other sites."),
]
_VERSIONED = re.compile(r"\d+\.\d+")


def parse(raw: str) -> dict[str, Any] | None:
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("root"), dict) else None


def findings_from_web(data: dict[str, Any]) -> list[dict[str, Any]]:
    host = f"{data.get('target', '?')}:{data.get('port', '?')}"
    root = data["root"]
    if "error" in root:
        return number_findings([make_finding(
            title=f"Web service on {host} did not answer", severity="info", category="web",
            source="web_check", target=host, detail=clip(root["error"], 200), confidence="high")], "W")
    headers = {str(k).lower(): str(v) for k, v in root.get("headers", []) if isinstance(k, str)}
    out = []
    for name, severity, title, why in _HEADERS:
        if name == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""):
            continue
        if name not in headers:
            out.append(make_finding(
                title=f"{title} on {host}", severity=severity, category="web", source="web_check",
                target=host, detail=why, evidence=f"HTTP {root.get('status')} response had no '{name}' header",
                recommendation=f"Add the {name} header in the web server or application.",
                confidence="high", remediation={"kind": "add_security_header", "header": name}))
    server = headers.get("server", "") + " " + headers.get("x-powered-by", "")
    if _VERSIONED.search(server):
        out.append(make_finding(
            title=f"Web server reveals its version on {host}", severity="low", category="web",
            source="web_check", target=host, detail="Version banners help attackers pick known exploits.",
            evidence=clip(server.strip(), 120), recommendation="Hide or generalise the Server / X-Powered-By headers.",
            confidence="high", remediation={"kind": "hide_server_banner"}))
    for header, value in root.get("headers", []):
        if str(header).lower() == "set-cookie":
            lowered = str(value).lower()
            missing = [f for f in ("httponly", "samesite") if f not in lowered]
            if missing:
                out.append(make_finding(
                    title=f"Cookie without {' and '.join(missing)} on {host}", severity="low", category="web",
                    source="web_check", target=host, detail="Weak cookie flags make session theft easier.",
                    evidence=clip(str(value).split("=")[0], 60), confidence="high",
                    recommendation="Set HttpOnly and SameSite on session cookies.",
                    remediation={"kind": "harden_cookies"}))
    sample = str(root.get("body_sample", "")).lower()
    if "index of /" in sample:
        out.append(make_finding(
            title=f"Directory listing enabled on {host}", severity="medium", category="web", source="web_check",
            target=host, detail="The server lists files in a folder.", confidence="medium",
            recommendation="Disable directory listing.", remediation={"kind": "disable_directory_listing"}))
    robots = data.get("robots") or {}
    if robots.get("status") == 200 and "disallow" in str(robots.get("body_sample", "")).lower():
        out.append(make_finding(
            title=f"robots.txt lists hidden paths on {host}", severity="info", category="web", source="web_check",
            target=host, detail="Disallowed paths are often the interesting ones; do not rely on them for secrecy.",
            confidence="high"))
    return number_findings(out, "W")
