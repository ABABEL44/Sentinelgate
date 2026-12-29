"""Multi-step workflows. Every step still goes through the Policy Engine.

    scan -> vulnerability assessment -> remediation plan -> report

The workflow never calls a tool directly: each step is a normal request to
``handle_request`` so it is authorised, audited and can be denied.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from tool_router import router  # first: it puts policy/ on sys.path
from policy_engine import PolicyEngine, ToolRequest
from tool_router.artifacts import ArtifactError, ArtifactStore

ROOT = router.ROOT
REPORTS_DIR = ROOT / "reports"


def _step(engine, queue, user, role, tool, params=None, host="", port=None, flags=None,
          artifact_store: ArtifactStore | None = None,
          audit=None, approved_changes_dir: str | None = None) -> dict[str, Any]:
    return router.handle_request(
        ToolRequest(user=user, role=role, tool=tool, flags=flags or [], target_host=host,
                    target_port=port, params=params or {}), engine, queue,
        artifact_store=artifact_store, audit=audit, approved_changes_dir=approved_changes_dir)


def _failed(step: dict[str, Any]) -> str | None:
    if step.get("artifact_id"):
        return None
    if step.get("approval_required"):
        return "needs approval"
    return step.get("reason") or (step.get("output") or "no result")[:200]


def run_assessment(engine: PolicyEngine, queue: router.ApprovalQueue, *, user: str, role: str,
                   host: str, port: int, flags: list[str] | None = None,
                   before_vuln_id: str | None = None, title: str | None = None,
                   artifact_store: ArtifactStore | None = None,
                   audit=None, approved_changes_dir: str | None = None) -> dict[str, Any]:
    """Scan one target and produce findings, a fix plan and a report."""
    steps: list[dict[str, Any]] = []

    def go(label: str, **kwargs) -> dict[str, Any] | None:
        step = _step(engine, queue, user, role, artifact_store=artifact_store, audit=audit,
                     approved_changes_dir=approved_changes_dir, **kwargs)
        steps.append({"step": label, "decision": step.get("decision"), "reason": step.get("reason"),
                      "artifact_id": step.get("artifact_id"), "output": step.get("output")})
        return step if not _failed(step) else None

    scan = go("scan", tool="nmap", host=host, port=port, flags=flags or ["-sV"])
    if not scan:
        return {"ok": False, "stopped_at": "scan", "reason": _failed(steps[-1] | {"artifact_id": None}) or steps[-1]["reason"] or steps[-1]["output"], "steps": steps}

    params = {"artifact_ids": [scan["artifact_id"]]}
    if before_vuln_id:
        params["compare_to"] = before_vuln_id
    vuln = go("vulnerability assessment", tool="vuln_assess", params=params)
    if not vuln:
        return {"ok": False, "stopped_at": "vulnerability assessment", "reason": steps[-1]["reason"] or steps[-1]["output"], "steps": steps}
    evidence_ids = [vuln["artifact_id"]]
    if port != 443:  # web_check, nikto, dir_enum and gobuster speak plain HTTP only
        web = go("web check", tool="web_check", host=host, port=port)
        if web:
            evidence_ids.append(web["artifact_id"])
        directories = go("directory scan", tool="dir_enum", host=host, port=port)
        if directories:
            evidence_ids.append(directories["artifact_id"])
        nikto = go("nikto scan", tool="nikto", host=host, port=port)
        if nikto:
            evidence_ids.append(nikto["artifact_id"])
        gobuster = go("gobuster scan", tool="gobuster", host=host, port=port)
        if gobuster:
            evidence_ids.append(gobuster["artifact_id"])
    else:  # :443 — check the certificate and legacy protocol support instead
        tls = go("TLS check", tool="tls_check", host=host, port=port)
        if tls:
            evidence_ids.append(tls["artifact_id"])
    plan = go("remediation plan", tool="remediation_plan", params={"artifact_ids": evidence_ids})
    ids = evidence_ids + ([plan["artifact_id"]] if plan else [])
    rep = go("report", tool="report", params={"artifact_ids": ids, "title": title or f"Security assessment of {host}"})
    return {"ok": bool(rep), "scan_id": scan["artifact_id"], "vuln_id": vuln["artifact_id"],
            "plan_id": plan["artifact_id"] if plan else None, "report_id": rep["artifact_id"] if rep else None,
            "steps": steps}


def run_verification(engine: PolicyEngine, queue: router.ApprovalQueue, *, user: str, role: str,
                     vuln_id: str, artifact_store: ArtifactStore | None = None,
                     audit=None, approved_changes_dir: str | None = None) -> dict[str, Any]:
    """Re-scan the target of an earlier assessment and compare the results."""
    artifact_store = artifact_store if artifact_store is not None else router.ARTIFACT_STORE
    try:
        before = artifact_store.get(vuln_id)
        if before["tool"] != "vuln_assess" or not before["data"].get("sources"):
            raise ArtifactError("That result is not a vulnerability assessment")
        scan = artifact_store.get(before["data"]["sources"][0])
        target = scan["target"]
        host, port = target["host"], target["port"]
    except (ArtifactError, KeyError, TypeError) as exc:
        return {"ok": False, "stopped_at": "lookup", "reason": str(exc), "steps": []}
    return run_assessment(engine, queue, user=user, role=role, host=host, port=port,
                          before_vuln_id=vuln_id, title=f"Verification of {host}",
                          artifact_store=artifact_store, audit=audit,
                          approved_changes_dir=approved_changes_dir)


def export_report(report_id: str, directory: Path | None = None,
                  artifact_store: ArtifactStore | None = None) -> list[Path]:
    """Write the report's .md and .html to disk (reports/ is git-ignored)."""
    artifact_store = artifact_store if artifact_store is not None else router.ARTIFACT_STORE
    record = artifact_store.get(report_id)
    if record["tool"] != "report":
        raise ArtifactError("That result is not a report")
    out = Path(directory or REPORTS_DIR)
    out.mkdir(parents=True, exist_ok=True)
    paths = []
    for ext, key in (("md", "markdown"), ("html", "html")):
        path = out / f"report-{report_id[:12]}.{ext}"
        path.write_text(record["data"][key], encoding="utf-8")
        paths.append(path)
    return paths


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run an assessment workflow through the policy engine")
    sub = parser.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("assess", help="scan -> assess -> plan -> report")
    a.add_argument("host"); a.add_argument("port", type=int)
    a.add_argument("--user", default="cli"); a.add_argument("--role", default="analyst")
    a.add_argument("--compare-to", help="earlier vulnerability assessment id (verification)")
    args = parser.parse_args(argv)

    engine = PolicyEngine(ROOT / "policy" / "policy.yaml", ROOT / "policy" / "policy.schema.json")
    result = run_assessment(engine, router.ApprovalQueue(), user=args.user, role=args.role,
                            host=args.host, port=args.port, before_vuln_id=args.compare_to)
    for step in result["steps"]:
        print(f"- {step['step']}: {step['decision']} {step['reason'] or ''}")
        if step["output"]:
            print("  " + step["output"].replace("\n", "\n  "))
    if result["ok"]:
        for path in export_report(result["report_id"]):
            print("report written:", path)
    else:
        print("workflow stopped at:", result.get("stopped_at"), "-", result.get("reason"))
    ok, message = router.AUDIT.verify()
    print("audit chain:", "valid" if ok else f"BROKEN ({message})")
    return 0 if result["ok"] and ok else 1


if __name__ == "__main__":
    sys.exit(main())
