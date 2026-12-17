"""Turn Nikto's plain-text report into findings (runs outside the sandbox, on
text Nikto already produced — never re-runs or trusts it as code)."""

from __future__ import annotations

import re
from typing import Any

from analysis.common import clip, make_finding, number_findings

# A finding line in nikto's default text report looks like one of:
#   + /admin/: Admin login page/section found.
#   + OSVDB-3233: /icons/README: Apache default file found.
#   + Server: Werkzeug 2.0.1
_LEADING_PATH = re.compile(r"^(?:OSVDB-\d+:\s*)?(?P<path>/\S*?):\s*(?P<rest>.+)$")
_SKIP_PREFIXES = ("target ip", "target hostname", "target port", "start time", "end time",
                  "server:", "site link", "no web server found", "this might take awhile",
                  "multiple ip", "cookie ")
_SUMMARY_LINE = re.compile(r"^\d+ host\(s\) tested$", re.I)
_HIGH_WORDS = re.compile(r"\b(RCE|remote code execution|SQL injection)\b|OSVDB-\d+.*\b(vulnerable|exploit)\b", re.I)
_MEDIUM_WORDS = re.compile(
    r"\b(outdated|out-of-date|vulnerable|XSS|cross.site|disclosure|exposed|"
    r"default (credentials|password)|directory indexing|git repository)\b", re.I)
MAX_LINES = 2000


def parse_and_assess(raw: str, *, target: str) -> dict[str, Any]:
    lines = raw.splitlines()[:MAX_LINES]
    findings = []
    for line in lines:
        line = line.strip()
        if not line.startswith("+ "):
            continue
        body = line[2:].strip()
        if not body or body.lower().startswith(_SKIP_PREFIXES) or _SUMMARY_LINE.match(body):
            continue
        match = _LEADING_PATH.match(body)
        path, text = (match.group("path"), match.group("rest")) if match else ("", body)
        severity = ("high" if _HIGH_WORDS.search(body) else
                    "medium" if _MEDIUM_WORDS.search(body) else "low")
        findings.append(make_finding(
            title=clip(text, 140), severity=severity, category="web-scan", source="nikto",
            target=f"{target}{path}", detail=clip(body, 400),
            recommendation="Review this item and update or remove the affected software/file if it is not needed.",
            confidence="medium"))
    return {"raw_lines": len(lines), "findings": number_findings(findings, "N")}
