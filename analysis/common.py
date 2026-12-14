"""Shared helpers for the analysis modules.

Everything here is pure Python: no network, no subprocesses, no file writes.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}  # critical = 0


def severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def make_finding(
    *,
    title: str,
    severity: str,
    category: str,
    source: str,
    detail: str = "",
    target: str = "",
    evidence: str = "",
    recommendation: str = "",
    confidence: str = "medium",
    cve: str | None = None,
    cvss: float | None = None,
    references: list[str] | None = None,
    remediation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A finding is a plain dict so it can be stored as JSON.

    ``remediation`` is a small machine-readable hint (for example
    ``{"kind": "upgrade_package", "product": "openssh", "fixed": "9.8p1"}``)
    that the remediation planner turns into concrete steps.
    """
    if severity not in SEVERITY_RANK:
        raise ValueError(f"unknown severity {severity!r}")
    return {
        "title": title,
        "severity": severity,
        "category": category,
        "source": source,
        "detail": detail,
        "target": target,
        "evidence": evidence,
        "recommendation": recommendation,
        "confidence": confidence,
        "cve": cve,
        "cvss": cvss,
        "references": references or [],
        "remediation": remediation or {},
    }


def sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(findings, key=lambda f: (SEVERITY_RANK[f["severity"]], f["title"]))


def number_findings(findings: list[dict[str, Any]], prefix: str = "F") -> list[dict[str, Any]]:
    """Give each finding a stable id such as F-001 (after sorting)."""
    for index, finding in enumerate(sort_findings(findings), start=1):
        finding["id"] = f"{prefix}-{index:03d}"
    return sort_findings(findings)


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")


def is_safe_username(value: str) -> bool:
    """A conservative Unix-style username, safe to place in a shell command."""
    return bool(_USERNAME_RE.match(value))


def defang(value: str) -> str:
    """Make an indicator unclickable (hxxp://example[.]com) for reports."""
    return value.replace("http", "hxxp").replace(".", "[.]")


def clip(value: str, limit: int = 200) -> str:
    value = "".join(ch if ch.isprintable() else " " for ch in str(value))
    return value if len(value) <= limit else value[: limit - 1] + "…"
