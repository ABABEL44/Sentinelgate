"""Policy-gated tool routing for the sandboxed security assistant."""

from __future__ import annotations

import contextvars
import json
import os
import sys
import threading
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (ROOT, ROOT / "policy"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from audit.audit_log import AuditLogger
from policy_engine import PolicyEngine, ToolRequest, Verdict
from tool_router.adapters import (dir_enum_adapter, gobuster_adapter, nikto_adapter,
                                  nmap_adapter, tls_check_adapter, web_check_adapter)
from analysis import dir_findings, gobuster_findings, nikto_findings, tls_findings, web_findings
from tool_router import native
from tool_router.artifacts import ArtifactStore
from tool_router.artifacts import STORE as ARTIFACT_STORE
from tool_router.attestation import DockerSandboxAttestor, SandboxAttestationError
from tool_router.sanitizer import sanitize_tool_output

ADAPTERS = {"nmap": nmap_adapter.execute, "nmap_aggressive": nmap_adapter.execute,
            "web_check": web_check_adapter.execute, "nikto": nikto_adapter.execute,
            "dir_enum": dir_enum_adapter.execute, "tls_check": tls_check_adapter.execute,
            "gobuster": gobuster_adapter.execute}
AUDIT = AuditLogger()

# Per-call context (engine, approver, id of the result that was saved). A
# ContextVar keeps ``_execute(request)`` a one-argument function.
_CTX: contextvars.ContextVar[dict | None] = contextvars.ContextVar("router_ctx", default=None)
SCAN_TOOLS = native.SCAN_TOOLS
NETWORK_RESULT_TOOLS = native.SCAN_TOOLS + ("web_check", "nikto", "dir_enum", "tls_check", "gobuster")
MAX_SAVED_SCAN_CHARS = 200_000


@dataclass(frozen=True)
class PendingRequest:
    request_id: str
    request: ToolRequest
    created_at: str


class ApprovalQueue:
    """Queue of requests awaiting human approval.

    Pass ``path`` to keep pending requests on disk so a restart does not lose
    them. Expiry is still enforced from ``created_at`` when someone approves.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        self._pending: dict[str, PendingRequest] = {}
        self._path = Path(path) if path else None
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        if not self._path or not self._path.exists():
            return
        try:
            rows = json.loads(self._path.read_text(encoding="utf-8"))
            for row in rows:
                request = ToolRequest(**row["request"])
                self._pending[row["request_id"]] = PendingRequest(
                    row["request_id"], request, row["created_at"])
        except (OSError, ValueError, TypeError, KeyError):
            self._pending = {}  # unreadable file: fail closed, nothing is approvable

    def _save(self) -> None:
        if not self._path:
            return
        rows = [{"request_id": p.request_id, "created_at": p.created_at,
                 "request": asdict(p.request)} for p in self._pending.values()]
        self._path.parent.mkdir(parents=True, exist_ok=True)
        temp = self._path.with_suffix(".tmp")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(rows, handle)
        os.replace(temp, self._path)

    def enqueue(self, request_id: str, request: ToolRequest, created_at: str) -> None:
        with self._lock:
            if request_id in self._pending:
                raise ValueError("request_id is already pending")
            self._pending[request_id] = PendingRequest(request_id, request, created_at)
            self._save()

    def pending(self) -> dict[str, PendingRequest]:
        return dict(self._pending)

    def get(self, request_id: str) -> PendingRequest | None:
        return self._pending.get(request_id)

    def remove(self, request_id: str) -> PendingRequest | None:
        with self._lock:
            item = self._pending.pop(request_id, None)
            if item is not None:
                self._save()
            return item


def _audit(event: str, request_id: str, request: ToolRequest, decision: str,
           result: str, policy_version: int | None, audit: AuditLogger | None = None,
           **extra: object) -> None:
    audit = audit if audit is not None else AUDIT
    audit.append({
        "event": event, "request_id": request_id, "user": request.user,
        "role": request.role, "tool": request.tool, "decision": decision,
        "result": result, "policy_version": policy_version, **extra,
    })


def _save(request: ToolRequest, target: dict, summary: str, data: dict,
          store: ArtifactStore | None = None) -> None:
    store = store if store is not None else ARTIFACT_STORE
    ctx = _CTX.get() or {}
    record = store.save(
        tool=request.tool, user=request.user, role=request.role,
        request_id=ctx.get("request_id", ""), target=target, summary=summary, data=data)
    ctx["artifact_id"] = record["id"]


def _execute(request: ToolRequest) -> str:
    """Execute an authorized request. Sandbox tools need runtime attestation;
    native analysis tools run in-process on files/results the policy approved."""
    ctx = _CTX.get() or {}
    store: ArtifactStore = ctx.get("artifact_store", ARTIFACT_STORE)
    audit: AuditLogger = ctx.get("audit", AUDIT)
    if request.tool in native.NATIVE_TOOLS:
        try:
            native_ctx = {**ctx, "audit": audit}
            result = native.run(request, ctx["engine"], store, native_ctx)
            _save(request, result.target, result.summary, result.data, store=store)
            return sanitize_tool_output(result.text)
        except native.NativeError as exc:
            return f"ERROR: {exc}"
        except Exception as exc:  # an analysis bug must not crash the server
            return f"ERROR: analysis failed: {type(exc).__name__}: {exc}"

    try:
        DockerSandboxAttestor().attest()
    except SandboxAttestationError as exc:
        return f"ERROR: sandbox attestation failed: {exc}"

    adapter = ADAPTERS.get(request.tool)
    if adapter is None:
        return f"ERROR: no adapter registered for '{request.tool}'"
    try:
        raw = adapter(request)
        if request.tool in NETWORK_RESULT_TOOLS and not raw.startswith("ERROR:"):
            try:
                return _save_network_result(request, raw, store=store)
            except Exception as exc:  # saving is best effort for scans
                return sanitize_tool_output(raw) + f"\n(note: result could not be saved: {exc})"
        return sanitize_tool_output(raw)
    except Exception as exc:  # adapters are an isolation boundary
        return f"ERROR: adapter execution failed: {exc}"


def _save_network_result(request: ToolRequest, raw: str, store: ArtifactStore | None = None) -> str:
    """Parse, save and summarise the output of a network/web scanning tool."""
    store = store if store is not None else ARTIFACT_STORE
    target = {"host": request.target_host, "port": request.target_port}
    label = f"{request.target_host}:{request.target_port}"

    if request.tool == "web_check":
        parsed = web_findings.parse(raw)
        if parsed is None:
            return "ERROR: web check returned unreadable output"
        data = {"scanner": "web_check", "output": raw[:MAX_SAVED_SCAN_CHARS],
                "findings": web_findings.findings_from_web(parsed)}
        summary = f"Web check of {label}"

    elif request.tool == "nikto":
        parsed = nikto_findings.parse_and_assess(raw, target=label)
        data = {"scanner": "nikto", "output": raw[:MAX_SAVED_SCAN_CHARS], "findings": parsed["findings"]}
        summary = f"Nikto scan of {label}"

    elif request.tool == "dir_enum":
        parsed = dir_findings.json_loads_or_none(raw)
        if parsed is None:
            return "ERROR: directory scan returned unreadable output"
        data = {"scanner": "dir_enum", "output": raw[:MAX_SAVED_SCAN_CHARS],
                "findings": dir_findings.findings_from_dir_enum(parsed)}
        summary = f"Directory scan of {label}"

    elif request.tool == "tls_check":
        parsed = dir_findings.json_loads_or_none(raw)
        if parsed is None:
            return "ERROR: TLS check returned unreadable output"
        data = {"scanner": "tls_check", "output": raw[:MAX_SAVED_SCAN_CHARS],
                "findings": tls_findings.findings_from_tls(parsed)}
        summary = f"TLS check of {label}"

    elif request.tool == "gobuster":
        parsed = gobuster_findings.findings_from_gobuster(raw, target=label)
        data = {"scanner": "gobuster", "output": raw[:MAX_SAVED_SCAN_CHARS],
                "findings": parsed["findings"]}
        summary = f"Gobuster scan of {label}"

    else:
        _save(request, target, f"Nmap scan of {label}", {"scanner": "nmap", "output": raw[:MAX_SAVED_SCAN_CHARS]},
              store=store)
        return sanitize_tool_output(raw)

    _save(request, target, summary, data, store=store)
    return sanitize_tool_output(
        f"{summary}: {len(data['findings'])} finding(s).\n"
        + "\n".join(f"  [{f['severity'].upper()}] {f['id']} {f['title']}" for f in data["findings"][:8]))


def _derived_scope_problem(request: ToolRequest, engine: PolicyEngine,
                           store: ArtifactStore | None = None) -> str | None:
    """Derived tools work on saved scans; the scan's target must still be in scope."""
    store = store if store is not None else ARTIFACT_STORE
    if request.tool not in native.NATIVE_TOOLS:
        return None
    for artifact_id in request.params.get("artifact_ids", []) or []:
        try:
            record = store.get(artifact_id)
        except Exception as exc:
            return f"Result {str(artifact_id)[:8]} cannot be used: {exc}"
        target = record.get("target") or {}
        if record["tool"] in NETWORK_RESULT_TOOLS:
            ok, why = engine.check_target_scope(target.get("host", ""), target.get("port"))
            if not ok:
                return f"Target of result {artifact_id[:8]} is no longer in scope: {why}"
    return None


def handle_request(request: ToolRequest, engine: PolicyEngine, queue: ApprovalQueue,
                   request_id: str | None = None, artifact_store: ArtifactStore | None = None,
                   audit: AuditLogger | None = None, approved_changes_dir: str | None = None) -> dict:
    """Evaluate a request and either deny it, queue it, or execute it.

    ``artifact_store``/``audit`` default to this module's single shared
    instances (the original, single-tenant behavior this project has always
    had) but a caller serving more than one organization passes each
    organization's own instances here, so one organization's saved scans,
    findings and audit history are never reachable through another's.
    """
    artifact_store = artifact_store if artifact_store is not None else ARTIFACT_STORE
    audit = audit if audit is not None else AUDIT
    request_id = request_id or str(uuid.uuid4())
    if not isinstance(request_id, str) or not request_id.strip() or len(request_id) > 128:
        raise ValueError("request_id must be a non-empty string of at most 128 characters")

    decision = engine.evaluate(request)
    result = {**decision.to_log_row(), "request_id": request_id, "output": None}
    _audit("policy_decision", request_id, request, decision.verdict.value,
           decision.reason, decision.policy_version, audit=audit)

    if decision.verdict == Verdict.DENY:
        return result
    if decision.verdict == Verdict.ALLOW_PENDING_APPROVAL:
        try:
            queue.enqueue(request_id, request, decision.timestamp)
        except ValueError as exc:
            return {**result, "decision": "error", "reason": str(exc)}
        return {**result, "approval_required": True}

    problem = _derived_scope_problem(request, engine, store=artifact_store)
    if problem:
        _audit("tool_execution", request_id, request, "denied", problem, decision.policy_version, audit=audit)
        return {**result, "decision": "deny", "verdict": "deny", "reason": problem}

    token = _CTX.set({"engine": engine, "request_id": request_id, "artifact_store": artifact_store,
                      "audit": audit, "approved_changes_dir": approved_changes_dir})
    try:
        output = _execute(request)
        artifact_id = (_CTX.get() or {}).get("artifact_id")
    finally:
        _CTX.reset(token)
    _audit("tool_execution", request_id, request, "executed", output,
           decision.policy_version, audit=audit, artifact_id=artifact_id)
    return {**result, "output": output, "artifact_id": artifact_id}


def _can_approve_high_risk(approver_role: str, engine: PolicyEngine) -> bool:
    for approver in engine.policy["approval"].get("approvers", []):
        if approver.get("role") == approver_role:
            return approver.get("can_approve_up_to") == "high"
    return False


def _is_expired(pending: PendingRequest, engine: PolicyEngine) -> bool:
    try:
        created_at = datetime.fromisoformat(pending.created_at.replace("Z", "+00:00"))
    except ValueError:
        return True
    timeout = engine.policy["approval"].get("approval_timeout_seconds", 0)
    return datetime.now(timezone.utc) > created_at + timedelta(seconds=timeout)


def approve_request(request_id: str, approver_user: str, approver_role: str,
                    engine: PolicyEngine, queue: ApprovalQueue,
                    artifact_store: ArtifactStore | None = None, audit: AuditLogger | None = None,
                    approved_changes_dir: str | None = None) -> dict:
    artifact_store = artifact_store if artifact_store is not None else ARTIFACT_STORE
    audit = audit if audit is not None else AUDIT
    pending = queue.get(request_id)
    if pending is None:
        return {"request_id": request_id, "decision": "error", "reason": "No pending request with that ID"}
    if not _can_approve_high_risk(approver_role, engine):
        return {"request_id": request_id, "decision": "denied", "reason": f"Role '{approver_role}' is not authorized to approve high-risk requests"}

    request = pending.request
    # Separation of duties: nobody approves their own high-risk request.
    if approver_user == request.user and os.environ.get("ALLOW_SELF_APPROVAL") != "1":
        reason = "Approvers cannot approve their own requests"
        _audit("approval_refused", request_id, request, "denied", reason, engine.policy.get("policy_version"),
               audit=audit, approver=approver_user)
        return {"request_id": request_id, "decision": "denied", "reason": reason}
    if _is_expired(pending, engine):
        queue.remove(request_id)
        reason = "Approval request expired before it was approved"
        _audit("approval_expired", request_id, request, "expired", reason, engine.policy.get("policy_version"),
               audit=audit)
        return {"request_id": request_id, "decision": "expired", "reason": reason}

    # Re-check the original request immediately before executing it.
    decision = engine.evaluate(request)
    if decision.verdict != Verdict.ALLOW_PENDING_APPROVAL:
        queue.remove(request_id)
        reason = "Policy changed or request is no longer eligible for approval"
        _audit("approval_invalidated", request_id, request, "approval_invalidated", reason, decision.policy_version,
               audit=audit)
        return {**decision.to_log_row(), "request_id": request_id, "decision": "approval_invalidated", "reason": reason, "output": None}

    queue.remove(request_id)
    problem = _derived_scope_problem(request, engine, store=artifact_store)
    if problem:
        _audit("approval_invalidated", request_id, request, "approval_invalidated", problem, decision.policy_version,
               audit=audit)
        return {**decision.to_log_row(), "request_id": request_id, "decision": "approval_invalidated",
                "reason": problem, "output": None}
    token = _CTX.set({"engine": engine, "request_id": request_id, "approver": approver_user,
                      "artifact_store": artifact_store, "audit": audit,
                      "approved_changes_dir": approved_changes_dir})
    try:
        output = _execute(request)
        artifact_id = (_CTX.get() or {}).get("artifact_id")
    finally:
        _CTX.reset(token)
    _audit("approval_execution", request_id, request, "approved_and_executed", output,
           decision.policy_version, audit=audit, approver=approver_user, approval_role=approver_role,
           artifact_id=artifact_id)
    return {**decision.to_log_row(), "request_id": request_id, "decision": "approved_and_executed",
            "approver": approver_user, "approval_role": approver_role, "output": output,
            "artifact_id": artifact_id}


def deny_request(request_id: str, approver_user: str, approver_role: str,
                 engine: PolicyEngine, queue: ApprovalQueue, audit: AuditLogger | None = None) -> dict:
    audit = audit if audit is not None else AUDIT
    pending = queue.get(request_id)
    if pending is None:
        return {"request_id": request_id, "decision": "error", "reason": "No pending request with that ID"}
    if not _can_approve_high_risk(approver_role, engine):
        return {"request_id": request_id, "decision": "denied", "reason": f"Role '{approver_role}' is not authorized to deny high-risk requests"}

    queue.remove(request_id)
    reason = "Request denied by authorized approver"
    _audit("approval_denial", request_id, pending.request, "denied", reason,
           engine.policy.get("policy_version"), audit=audit, approver=approver_user, approval_role=approver_role)
    return {"request_id": request_id, "decision": "denied", "approver": approver_user,
            "approval_role": approver_role, "reason": reason}


if __name__ == "__main__":
    engine = PolicyEngine(
        ROOT / "policy" / "policy.yaml",
        ROOT / "policy" / "policy.schema.json",
    )
    response = handle_request(
        ToolRequest(
            user="local_smoke_test",
            role="analyst",
            tool="nmap",
            flags=["-sV"],
            target_host="10.50.0.12",
            target_port=8080,
        ),
        engine,
        ApprovalQueue(),
    )
    print(response)
