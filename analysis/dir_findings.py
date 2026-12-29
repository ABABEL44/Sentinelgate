"""Classify the results of sandbox/dir_enum.py into findings."""

from __future__ import annotations

from typing import Any

from analysis.common import classify_web_path, clip, make_finding, number_findings


def findings_from_dir_enum(data: dict[str, Any]) -> list[dict[str, Any]]:
    host = f"{data.get('target', '?')}:{data.get('port', '?')}"
    out = []
    for item in data.get("results", []):
        status = item.get("status")
        path = str(item.get("path", ""))
        if "error" in item:
            continue
        classified = classify_web_path(path, status)
        if classified is None:
            continue
        severity, why = classified
        out.append(make_finding(
            title=f"{path} is reachable (HTTP {status}) on {host}", severity=severity, category="web-scan",
            source="dir_enum", target=f"{host}{path}", detail=why,
            evidence=f"HTTP {status}, content-type {clip(item.get('content_type', ''), 60)}",
            recommendation="Remove it if unused, or restrict access (authentication, IP allowlist, or take it offline).",
            confidence="medium"))
    return number_findings(out, "D")


def json_loads_or_none(raw: str) -> dict[str, Any] | None:
    import json
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None
