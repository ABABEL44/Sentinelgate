"""Classify the results of sandbox/dir_enum.py into findings."""

from __future__ import annotations

from typing import Any

from analysis.common import clip, make_finding, number_findings

# path fragment -> (severity, why)
_SENSITIVE = [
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
_IGNORE_STATUS = {404, 400}


def findings_from_dir_enum(data: dict[str, Any]) -> list[dict[str, Any]]:
    host = f"{data.get('target', '?')}:{data.get('port', '?')}"
    out = []
    for item in data.get("results", []):
        status = item.get("status")
        path = str(item.get("path", ""))
        if "error" in item or status in _IGNORE_STATUS or status is None:
            continue
        match = next(((s, w) for frag, s, w in _SENSITIVE if frag in path.lower()), None)
        if match:
            severity, why = match
        elif status in (401, 403):
            severity, why = "info", "Exists but access is restricted (not necessarily a problem)."
        elif path == "/":
            continue
        else:
            severity, why = "low", "Reachable path worth a manual look."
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
