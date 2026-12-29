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


# path fragment -> (severity, why). Shared by every content-discovery tool
# (dir_enum, gobuster, ...) so the same path is judged the same way no
# matter which tool found it, and a new risky fragment only needs adding
# in one place.
SENSITIVE_PATH_FRAGMENTS = [
    (".git/", "high", "Exposes the full source history, including anything ever committed (secrets, old code)."),
    (".svn/", "high", "Exposes the Subversion metadata, often enough to reconstruct source files."),
    (".hg/", "high", "Exposes the Mercurial repository metadata and history."),
    (".env", "high", "Environment files commonly hold passwords, API keys and database credentials."),
    (".htpasswd", "high", "Contains password hashes for HTTP basic auth."),
    ("id_rsa", "high", "A private SSH key reachable over HTTP would let an attacker log in as that user."),
    (".aws/credentials", "high", "AWS access keys reachable over HTTP give full account access if valid."),
    (".ssh/", "high", "SSH configuration or key material should never be web-reachable."),
    ("credentials", "high", "Likely contains stored passwords, keys or tokens."),
    ("secrets", "high", "Likely contains application secrets or keys."),
    ("wp-config", "high", "WordPress's config file holds the database password and secret keys."),
    ("dump.sql", "high", "A raw database dump can expose every record in the application."),
    ("database.sql", "high", "A raw database dump can expose every record in the application."),
    ("db.sql", "high", "A raw database dump can expose every record in the application."),
    ("backup", "medium", "Backup files can contain source code, credentials or a full database dump."),
    (".dockercfg", "medium", "Docker registry credentials reachable over HTTP can expose private images."),
    ("docker-compose", "medium", "Can reveal internal service names, ports and sometimes embedded secrets."),
    ("phpmyadmin", "medium", "A database admin panel reachable from outside should be restricted or removed."),
    ("adminer", "medium", "A database admin panel reachable from outside should be restricted or removed."),
    ("pma/", "medium", "A database admin panel reachable from outside should be restricted or removed."),
    ("wp-admin", "medium", "A CMS admin panel reachable from outside is a common attack target."),
    ("wp-login", "medium", "A CMS login page reachable from outside is a common attack target."),
    ("xmlrpc.php", "medium", "WordPress's XML-RPC endpoint is a common target for brute force and amplification."),
    ("server-status", "medium", "Can reveal server internals, recent requests and visitor IPs."),
    ("server-info", "medium", "Can reveal server configuration and loaded modules."),
    ("actuator", "medium", "Spring Boot actuator endpoints can expose configuration and internals."),
    ("web.config", "medium", "IIS configuration files can reveal internal paths and connection strings."),
    ("appsettings", "medium", ".NET application settings often include connection strings or keys."),
    ("swagger", "low", "An exposed API spec makes it easier to find other endpoints to target."),
    ("openapi", "low", "An exposed API spec makes it easier to find other endpoints to target."),
    ("graphql", "low", "An exposed GraphQL endpoint is worth checking for introspection being left on."),
    ("node_modules", "low", "Exposed dependency trees can reveal library versions to target."),
    ("vendor/", "low", "Exposed dependency trees can reveal library versions to target."),
    ("admin", "low", "An admin area reachable from outside is worth reviewing."),
    ("console", "low", "A console or debug endpoint reachable from outside is worth reviewing."),
    ("debug", "low", "A debug endpoint can leak internal details."),
    ("metrics", "low", "A metrics endpoint can leak internal operational details if left open."),
]
IGNORE_HTTP_STATUS = {404, 400}


def classify_web_path(path: str, status: int | None) -> tuple[str, str] | None:
    """Severity + reason for a path a content-discovery tool found reachable,
    or None if this result isn't worth a finding at all (a 404/400, or the
    bare "/" with no restriction worth flagging)."""
    if status is None or status in IGNORE_HTTP_STATUS:
        return None
    match = next(((s, w) for frag, s, w in SENSITIVE_PATH_FRAGMENTS if frag in path.lower()), None)
    if match:
        return match
    if status in (401, 403):
        return "info", "Exists but access is restricted (not necessarily a problem)."
    if path in ("/", ""):
        return None
    return "low", "Reachable path worth a manual look."
