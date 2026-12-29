"""Turn gobuster's plain-text directory-mode report into findings (runs
outside the sandbox, on text gobuster already produced — never re-runs or
trusts it as code).

A result line in gobuster's default (-q, --no-color) directory-mode output
looks like one of:

    /admin                (Status: 200) [Size: 1234]
    /images               (Status: 301) [Size: 169] [--> /images/]

Paths are judged by the same shared rules as sandbox/dir_enum.py's results
(analysis.common.classify_web_path), so the same path is treated the same
way regardless of which tool found it.
"""

from __future__ import annotations

import re
from typing import Any

from analysis.common import classify_web_path, clip, make_finding, number_findings

_LINE_RE = re.compile(
    r"^(?P<path>/\S*)\s+\(Status:\s*(?P<status>\d{3})\)\s*\[Size:\s*(?P<size>\d+)\]"
    r"(?:\s*\[-->\s*(?P<redirect>\S+)\])?\s*$"
)
MAX_LINES = 2000


def parse(raw: str) -> list[dict[str, Any]]:
    """Every reachable-path line gobuster printed, in the order it printed
    them. Lines that aren't a result (gobuster's banner, progress or
    summary lines) are silently skipped — this never raises on unexpected
    output, since it is just reading text another process already wrote."""
    results = []
    for line in raw.splitlines()[:MAX_LINES]:
        match = _LINE_RE.match(line.strip())
        if not match:
            continue
        results.append({
            "path": match.group("path"),
            "status": int(match.group("status")),
            "size": int(match.group("size")),
            "redirect": match.group("redirect"),
        })
    return results


def findings_from_gobuster(raw: str, *, target: str) -> dict[str, Any]:
    results = parse(raw)
    out = []
    for item in results:
        classified = classify_web_path(item["path"], item["status"])
        if classified is None:
            continue
        severity, why = classified
        evidence = f"HTTP {item['status']}, size {item['size']}"
        if item["redirect"]:
            evidence += f", redirects to {clip(item['redirect'], 80)}"
        out.append(make_finding(
            title=f"{item['path']} is reachable (HTTP {item['status']}) on {target}",
            severity=severity, category="web-scan", source="gobuster",
            target=f"{target}{item['path']}", detail=why, evidence=evidence,
            recommendation="Remove it if unused, or restrict access (authentication, IP allowlist, or take it offline).",
            confidence="medium"))
    return {"raw_lines": len(raw.splitlines()), "results": results, "findings": number_findings(out, "G")}
