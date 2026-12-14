"""Build a Markdown and an HTML assessment report from saved results.

Everything that came from a scan, log or file is untrusted text. The HTML
renderer escapes every string, and the page is served with a strict CSP.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any

from analysis.common import SEVERITIES, SEVERITY_RANK, clip, defang, sort_findings

Block = tuple  # ("h2", text) | ("p", text) | ("table", headers, rows) | ("code", text) | ("ul", [text])

LIMITATIONS = [
    "CVE matching uses the service version banner and a small curated database; distributions often back-port fixes, so every match needs confirmation.",
    "File triage is static and heuristic. 'No indicators found' does not prove a file is safe.",
    "Log detections use fixed thresholds (5 failures in 120 seconds) and can miss slow or distributed attacks.",
    "Only authorised, in-scope targets were scanned, and fixes were exported as a script for a human to review and run; nothing was changed on any host.",
]


def _collect(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in items:
        for finding in (item.get("data") or {}).get("findings", []):
            out.append({**finding, "result": item["id"][:8]})
    return sort_findings(out)


def build_blocks(title: str, items: list[dict[str, Any]], plan: dict[str, Any] | None = None,
                 verification: dict[str, Any] | None = None, audit_status: dict[str, Any] | None = None,
                 summary_text: str | None = None) -> list[Block]:
    findings = _collect(items)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    blocks: list[Block] = [("h1", clip(title, 120))]
    blocks.append(("p", f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC by Secure AI Cyber Assistant."))

    blocks.append(("h2", "Executive summary"))
    if summary_text:
        blocks.append(("p", clip(summary_text, 1500)))
    total = len(findings)
    top = next((s for s in SEVERITIES if counts[s]), None)
    blocks.append(("p", (
        f"{total} finding(s): " + ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
        + f". Highest severity: {top}." if total else "No findings were produced by the analyses in this report. This does not mean the target is secure: only the scanned ports were checked, against a small curated CVE list.")))
    if plan and plan["actions"]:
        blocks.append(("p", f"{len(plan['actions'])} remediation action(s) are proposed. Review them before applying."))

    blocks.append(("h2", "Evidence analysed"))
    blocks.append(("table", ["Result", "Tool", "Target", "Summary"],
                   [[i["id"][:8], i["tool"], _target(i.get("target")), clip(i.get("summary", ""), 120)] for i in items]))
    for item in items:
        file_info = (item.get("data") or {}).get("file")
        if file_info:
            blocks.append(("p", f"{clip(file_info['name'], 80)}: SHA-256 {file_info['sha256']} ({file_info['size']} bytes)"))

    blocks.append(("h2", "Findings"))
    if findings:
        blocks.append(("table", ["ID", "Severity", "Finding", "Target", "Confidence"],
                       [[f"{f['result']}/{f.get('id', '')}", f["severity"], clip(f["title"], 140),
                         clip(f.get("target", ""), 60), f.get("confidence", "")] for f in findings]))
        for f in findings[:30]:
            lines = [f"Severity: {f['severity']}; confidence: {f.get('confidence', '')}"]
            if f.get("cve"):
                lines.append(f"{f['cve']} (CVSS {f.get('cvss')})")
            for key, label in (("detail", "What"), ("evidence", "Evidence"), ("recommendation", "Fix")):
                if f.get(key):
                    lines.append(f"{label}: {clip(f[key], 400)}")
            blocks.append(("h3", clip(f"{f['result']}/{f.get('id', '')}: {f['title']}", 160)))
            blocks.append(("ul", lines))
        if len(findings) > 30:
            blocks.append(("p", f"{len(findings) - 30} more finding(s) are in the saved results."))
    else:
        blocks.append(("p", "None."))

    iocs: dict[str, set[str]] = {}
    for item in items:
        for kind, values in ((item.get("data") or {}).get("iocs") or {}).items():
            iocs.setdefault(kind, set()).update(str(v) for v in values)
    if any(iocs.values()):
        blocks.append(("h2", "Indicators of compromise (defanged)"))
        for kind, values in sorted(iocs.items()):
            if values:
                blocks.append(("p", f"{kind}: " + ", ".join(sorted(v if "[.]" in v else defang(v) for v in values)[:30])))

    timeline = [(t["time"], t["summary"]) for i in items for t in (i.get("data") or {}).get("timeline", [])]
    if timeline:
        blocks.append(("h2", "Timeline"))
        blocks.append(("table", ["Time", "Event"], [[t, clip(s, 160)] for t, s in sorted(timeline)[:60]]))

    if plan:
        blocks.append(("h2", "Remediation plan"))
        blocks.append(("p", plan.get("warning", "")))
        for action in plan["actions"]:
            blocks.append(("h3", f"{action['id']} ({action['risk']} risk): {clip(action['title'], 120)}"))
            if action["commands"]:
                blocks.append(("code", "\n".join(action["commands"])))
            if action["rollback"]:
                blocks.append(("p", "Rollback:"))
                blocks.append(("code", "\n".join(action["rollback"])))
            blocks.append(("p", f"Verify: {action['verify']}"))
            if action["manual_steps"]:
                blocks.append(("ul", action["manual_steps"]))

    if verification:
        blocks.append(("h2", "Verification (before and after)"))
        blocks.append(("p", f"Resolved: {len(verification['resolved'])}. Still open: {len(verification['still_open'])}. New: {len(verification['new'])}."))
        rows = ([["resolved", clip(f['title'], 120)] for f in verification["resolved"]]
                + [["still open", clip(f['title'], 120)] for f in verification["still_open"]]
                + [["new", clip(f['title'], 120)] for f in verification["new"]])
        if rows:
            blocks.append(("table", ["Status", "Finding"], rows))

    blocks.append(("h2", "Audit trail"))
    if audit_status is not None:
        blocks.append(("p", f"Audit log hash chain: {'valid' if audit_status.get('valid') else 'BROKEN'} ({audit_status.get('entries', '?')} entries)."))
    blocks.append(("h2", "Limitations"))
    blocks.append(("ul", LIMITATIONS))
    return blocks


def _target(target: Any) -> str:
    if isinstance(target, dict):
        host = target.get("host") or target.get("path") or ""
        return f"{host}:{target['port']}" if target.get("port") else str(host)
    return str(target or "")


def to_markdown(blocks: list[Block]) -> str:
    def t(value: object) -> str:
        """Neutralise HTML/Markdown so untrusted text cannot render as markup."""
        return (str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("[", "\\[").replace("`", "'"))

    def cell(value: object) -> str:
        return t(value).replace("|", "\\|").replace("\n", " ")
    out: list[str] = []
    for block in blocks:
        kind = block[0]
        if kind in ("h1", "h2", "h3"):
            out.append(f"{'#' * int(kind[1])} {t(block[1])}\n")
        elif kind == "p":
            out.append(f"{t(block[1])}\n")
        elif kind == "ul":
            out.append("\n".join(f"- {t(x)}" for x in block[1]) + "\n")
        elif kind == "code":
            out.append("```\n" + block[1].replace("```", "'''") + "\n```\n")
        elif kind == "table":
            out.append("| " + " | ".join(block[1]) + " |")
            out.append("|" + "---|" * len(block[1]))
            out += ["| " + " | ".join(cell(c) for c in row) + " |" for row in block[2]]
            out.append("")
    return "\n".join(out)


_CSS = ("body{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#1b1f23}"
        "table{border-collapse:collapse;width:100%;margin:.5rem 0}td,th{border:1px solid #d0d7de;padding:4px 8px;text-align:left;font-size:13px}"
        "th{background:#f6f8fa}pre{background:#f6f8fa;padding:8px;overflow:auto}"
        ".critical{background:#ffd7d5}.high{background:#ffe3c9}.medium{background:#fff3c4}.low{background:#e3f1ff}")


def to_html(blocks: list[Block]) -> str:
    e = html.escape
    out = ["<!doctype html><html lang=en><head><meta charset=utf-8>",
           f"<title>{e(str(blocks[0][1]))}</title><style>{_CSS}</style></head><body>"]
    for block in blocks:
        kind = block[0]
        if kind in ("h1", "h2", "h3"):
            out.append(f"<{kind}>{e(block[1])}</{kind}>")
        elif kind == "p":
            out.append(f"<p>{e(block[1])}</p>")
        elif kind == "ul":
            out.append("<ul>" + "".join(f"<li>{e(str(x))}</li>" for x in block[1]) + "</ul>")
        elif kind == "code":
            out.append(f"<pre>{e(block[1])}</pre>")
        elif kind == "table":
            head = "".join(f"<th>{e(h)}</th>" for h in block[1])
            rows = []
            for row in block[2]:
                css = str(row[1]) if len(row) > 1 and str(row[1]) in SEVERITY_RANK else ""
                rows.append(f"<tr class=\"{css}\">" + "".join(f"<td>{e(str(c))}</td>" for c in row) + "</tr>")
            out.append(f"<table><tr>{head}</tr>{''.join(rows)}</table>")
    out.append("</body></html>")
    return "\n".join(out)


def build_report(title, items, plan=None, verification=None, audit_status=None, summary_text=None) -> dict[str, str]:
    blocks = build_blocks(title, items, plan, verification, audit_status, summary_text)
    return {"markdown": to_markdown(blocks), "html": to_html(blocks)}
