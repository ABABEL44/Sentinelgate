"""In-process tools: read evidence, analyse saved results, build reports.

These run inside the router process, not in the Docker sandbox, because they
never touch the network and only read files that the Policy Engine already
resolved inside an approved evidence folder.  The only file they WRITE is the
approved fix script in ``approved_changes/``, which is never executed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ai import summarizer
from analysis import alert_triage, cve_matcher, file_triage, log_analyzer, pcap_analyzer, remediation, report
from analysis.common import number_findings
from tool_router.artifacts import ArtifactError, ArtifactStore

ROOT = Path(__file__).resolve().parent.parent
SCAN_TOOLS = ("nmap", "nmap_aggressive")
NATIVE_TOOLS = ("log_analyze", "file_triage", "alert_triage", "pcap_analyze", "vuln_assess",
                "remediation_plan", "report", "remediation_apply")


class NativeError(RuntimeError):
    pass


@dataclass
class NativeResult:
    text: str
    data: dict[str, Any]
    summary: str
    target: dict[str, Any] = field(default_factory=dict)


def _read_evidence(path: Path, limit: int) -> tuple[bytes, int]:
    size = path.stat().st_size
    with path.open("rb") as handle:
        return handle.read(limit), size


def _counts(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "no findings"
    out = []
    for sev in ("critical", "high", "medium", "low", "info"):
        n = sum(1 for f in findings if f["severity"] == sev)
        if n:
            out.append(f"{n} {sev}")
    return ", ".join(out)


def _top(findings: list[dict[str, Any]], n: int = 5) -> str:
    return "\n".join(f"  [{f['severity'].upper()}] {f['id']} {f['title']}" for f in findings[:n])


def _load(store: ArtifactStore, ids: list[str], tools: tuple[str, ...]) -> list[dict[str, Any]]:
    records = []
    for artifact_id in ids:
        try:
            record = store.get(artifact_id)
        except ArtifactError as exc:
            raise NativeError(str(exc)) from exc
        if record["tool"] not in tools:
            raise NativeError(f"Result {artifact_id[:8]} came from '{record['tool']}', which this tool cannot use")
        records.append(record)
    return records


def gather_findings(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Findings from several results, with ids made unique ('abcd1234/V-001')."""
    out = []
    for record in records:
        for finding in record["data"].get("findings", []):
            out.append({**finding, "id": f"{record['id'][:8]}/{finding.get('id', '?')}"})
    return out


def run(request, engine, store: ArtifactStore, ctx: dict[str, Any]) -> NativeResult:
    tool = request.tool
    params = request.params

    if tool in ("log_analyze", "file_triage", "alert_triage", "pcap_analyze"):
        path, reason = engine.resolve_evidence(params.get("path"))
        if path is None:
            raise NativeError(reason)
        name = path.name
        if tool == "log_analyze":
            raw, _ = _read_evidence(path, 32 * 1024 * 1024)
            data = log_analyzer.analyze_log(raw, filename=name, year=params.get("year"))
            text = (f"Log analysis of {name} ({data['format']}): {data['events_total']} sign-in events, "
                    f"{_counts(data['findings'])}.\n{_top(data['findings'])}")
        elif tool == "file_triage":
            raw, size = _read_evidence(path, file_triage.MAX_READ)
            data = file_triage.triage_file(raw, filename=name, full_size=size)
            data["file"]["sha256"] = data["file"]["sha256"] if size <= file_triage.MAX_READ else "(partial read)"
            text = (f"File triage of {name}: {data['type']}, entropy {data['entropy']}.\n"
                    f"Verdict: {data['verdict']}.\n{_top(data['findings'])}")
        elif tool == "pcap_analyze":
            raw, _ = _read_evidence(path, 64 * 1024 * 1024)
            try:
                parsed = pcap_analyzer.analyze_pcap(raw, filename=name)
            except pcap_analyzer.PcapError as exc:
                raise NativeError(str(exc)) from exc
            parsed["findings"] = pcap_analyzer.findings_from_pcap(parsed)
            data = parsed
            text = (f"Packet capture analysis of {name}: {data['packet_count']} packet(s), "
                    f"{_counts(data['findings'])}.\n{_top(data['findings'])}")
        else:
            raw, _ = _read_evidence(path, 32 * 1024 * 1024)
            data = alert_triage.triage_alerts(raw, filename=name)
            text = (f"Alert triage of {name}: {data['alerts_total']} alerts in {len(data['groups'])} rule groups, "
                    f"{_counts(data['findings'])}.\n{_top(data['findings'])}")
        return NativeResult(text, data, text.splitlines()[0], {"path": name})

    ids = list(params.get("artifact_ids", []))

    if tool == "vuln_assess":
        records = _load(store, ids, SCAN_TOOLS)
        for record in records:  # the scan target must still be in scope
            target = record["target"]
            ok, why = engine.check_target_scope(target.get("host", ""), target.get("port"))
            if not ok:
                raise NativeError(f"Scan target is no longer in scope: {why}")
        text_in = "\n".join(r["data"]["output"] for r in records)
        data = cve_matcher.assess_scan(text_in)
        data["findings"] = number_findings(data["findings"], "V")
        data["sources"] = [r["id"] for r in records]
        compare_to = params.get("compare_to")
        if compare_to:
            before = _load(store, [compare_to], ("vuln_assess",))[0]
            data["verification"] = cve_matcher.compare_assessments(before["data"], data)
        v = data.get("verification")
        extra = (f"\nVerification against {compare_to[:8]}: {len(v['resolved'])} resolved, "
                 f"{len(v['still_open'])} still open, {len(v['new'])} new.") if v else ""
        text = (f"Vulnerability assessment of {', '.join(data['hosts']) or 'no hosts'}: "
                f"{len(data['services'])} services, {_counts(data['findings'])}. "
                f"CVE data: {data['cve_db']['version']} ({data['cve_db']['entries']} entries).\n"
                f"{_top(data['findings'])}{extra}")
        first = records[0]["target"] if records else {}
        return NativeResult(text, data, text.splitlines()[0], first)

    if tool == "remediation_plan":
        records = _load(store, ids, ("vuln_assess", "log_analyze", "file_triage", "alert_triage", "pcap_analyze",
                                      "web_check", "nikto", "dir_enum", "tls_check", "gobuster"))
        findings = gather_findings(records)
        plan = remediation.build_plan(findings)
        data = {"plan": plan, "sources": [r["id"] for r in records], "finding_count": len(findings)}
        text = (f"Remediation plan: {len(plan['actions'])} action(s) for {len(findings)} finding(s); "
                f"{len(plan['unplanned'])} need manual review.\n"
                + "\n".join(f"  {a['id']} [{a['risk']}] {a['title']}" for a in plan["actions"][:8]))
        return NativeResult(text, data, text.splitlines()[0])

    if tool == "report":
        records = _load(store, ids, ("log_analyze", "file_triage", "alert_triage", "pcap_analyze", "vuln_assess",
                                      "web_check", "nikto", "dir_enum", "tls_check", "gobuster", "remediation_plan"))
        items = [r for r in records if r["tool"] != "remediation_plan"]
        plan = next((r["data"]["plan"] for r in records if r["tool"] == "remediation_plan"), None)
        verification = next((r["data"]["verification"] for r in items if r["data"].get("verification")), None)
        ok, message = ctx["audit"].verify()
        entries = ctx["audit"].log_path.read_text().count("\n") if ctx["audit"].log_path.exists() else 0
        summary, source = summarizer.summarize(gather_findings(items))
        if source == "ai":
            summary = "(AI-written, check against the findings) " + summary
        out = report.build_report(params.get("title") or "Security assessment report", items, plan,
                                  verification, {"valid": ok, "entries": entries, "message": message},
                                  summary)
        data = {"markdown": out["markdown"], "html": out["html"], "sources": [r["id"] for r in records],
                "summary_source": source}
        text = f"Report built from {len(records)} result(s). Open it from the result list (HTML and Markdown)."
        return NativeResult(text, data, text)

    if tool == "remediation_apply":
        records = _load(store, ids, ("remediation_plan",))
        if len(records) != 1:
            raise NativeError("Give exactly one remediation plan")
        plan = records[0]["data"]["plan"]
        script = remediation.render_script(plan, approved_by=ctx.get("approver", "unknown"),
                                           approval_id=ctx.get("request_id", "unknown"))
        out_dir = Path(ctx.get("approved_changes_dir") or os.environ.get("APPROVED_CHANGES_DIR")
                       or ROOT / "approved_changes")
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_id = "".join(c for c in ctx.get("request_id", "x") if c.isalnum() or c in "-_")[:64] or "x"
        path = out_dir / f"{safe_id}.sh"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)  # never overwrite
        with os.fdopen(fd, "w") as handle:
            handle.write(script)
        data = {"script": script, "file": path.name, "plan_id": records[0]["id"],
                "executed": False, "approved_by": ctx.get("approver", "unknown")}
        text = (f"Approved change script exported as approved_changes/{path.name}. "
                "It was NOT run. Read it, test on a non-production machine, then run it yourself "
                "(it only prints commands until you set DRY_RUN=0).")
        return NativeResult(text, data, text)

    raise NativeError(f"No native tool named '{tool}'")
