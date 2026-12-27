"""
Minimal HTTP API boundary for the secure tool router.

The API accepts tool proposals but never executes tools directly.
Every request is converted into ToolRequest and passed through
PolicyEngine + ApprovalQueue.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "policy"))
sys.path.insert(0, str(ROOT / "tool_router"))

from policy_engine import PolicyEngine, ToolRequest
from router import ApprovalQueue, handle_request
from api.auth import AuthError, Sessions, UserStore, parse_cookie
from api import tenancy, totp
import router as router_module
from tool_router import workflows
from tool_router.artifacts import ArtifactError
from ai.providers import ChatProvider, build_provider


ENGINE = PolicyEngine(
    ROOT / "policy" / "policy.yaml",
    ROOT / "policy" / "policy.schema.json",
)

QUEUE = ApprovalQueue(
    path=os.environ.get("APPROVALS_PATH") or ROOT / "data" / "approvals.json"
)
USERS = UserStore()
SESSIONS = Sessions()
PROVIDER: ChatProvider = build_provider()
APPROVERS = {
    "lead_analyst": "lead_analyst",
}

# Multi-tenant support (see api/tenancy.py): the "default" tenant is this
# project's original single-tenant layout (policy/policy.yaml, artifacts/,
# logs/audit.log, data/approvals.json, approved_changes/), registered here
# exactly as it has always been built above, so nothing about an install
# that never creates another tenant changes. Any additional organization,
# created with `python -m api.tenancy create <tenant_id>`, gets its own
# scope, evidence, artifacts and audit log under data/tenants/<tenant_id>/.
TENANTS = tenancy.TenantRegistry()
TENANTS.register(tenancy.Tenant(
    tenant_id=tenancy.DEFAULT_TENANT,
    engine=ENGINE,
    queue=QUEUE,
    artifact_store=router_module.ARTIFACT_STORE,
    audit=router_module.AUDIT,
    approved_changes_dir=Path(os.environ.get("APPROVED_CHANGES_DIR") or ROOT / "approved_changes"),
))

# HTTPS is opt-in: set both env vars to a cert/key pair (self-signed is fine
# for local/lab use) and main() below wraps the listening socket in TLS.
# TLS_ACTIVE only flips to True once that wrap actually succeeds (see
# main()), so the Secure cookie flag below can never be set while the
# server is really only listening on plain HTTP.
TLS_CERT_FILE = os.environ.get("TLS_CERT_FILE")
TLS_KEY_FILE = os.environ.get("TLS_KEY_FILE")
TLS_ACTIVE = False


def _load_approver_tokens() -> dict[str, str]:
    """Approver tokens for demo mode only (no real accounts created yet).

    Demo mode is a bootstrapping convenience for a local, single-user lab —
    see USERS.enabled() below, which real accounts switch off entirely.
    There is deliberately NO baked-in default token here: a previous version
    shipped one ("CHANGE-ME-APPROVER-TOKEN") in this public repository,
    which meant anyone who read the source knew a working demo-mode
    approval token. Each token must now be supplied via an environment
    variable; an operator who hasn't set one simply has no demo approver
    configured, which _authenticated_approver() below treats as "no valid
    approver" rather than falling back to a known value. Fails closed,
    not open.
    """
    tokens: dict[str, str] = {}
    for role in APPROVERS:
        value = os.environ.get(f"APPROVER_TOKEN_{role.upper()}")
        if value:
            tokens[role] = value
    return tokens


APPROVER_TOKENS = _load_approver_tokens()

CHAT_PAGE = (ROOT / "api" / "static" / "chat.html").read_text(encoding="utf-8")

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}


class APIHandler(BaseHTTPRequestHandler):

    def _host_allowed(self) -> bool:
        """Reject requests whose Host header is not this machine.

        Stops DNS-rebinding, where a web page tricks the browser into
        talking to this local API under an attacker-controlled name.
        """
        raw = (self.headers.get("Host") or "").strip().lower()
        if raw.startswith("["):  # IPv6 literal such as [::1]:8081
            host = raw.split("]")[0] + "]"
        else:
            host = raw.rsplit(":", 1)[0] if ":" in raw else raw
        return host in ALLOWED_HOSTS

    # -- identity ---------------------------------------------------------
    # Once at least one account exists, login is required and the role comes
    # from the account. With no accounts the server runs in open "demo" mode
    # (user and role are claimed by the client): fine for a local lab only.

    def _session_token(self) -> str | None:
        return parse_cookie(self.headers.get("Cookie"))

    def _session(self) -> tuple[str, str] | None:
        return SESSIONS.lookup(self._session_token())

    def _need_login(self) -> bool:
        """True (and a 401 is sent) when login is required but missing."""
        if USERS.enabled() and self._session() is None:
            self._send_json(401, {"error": "login_required"})
            return True
        return False

    def _identity(self, data: dict) -> tuple[str, str]:
        if USERS.enabled():
            return self._session() or (None, None)  # session may expire between checks
        return data.get("user"), data.get("role")

    def _read_json(self) -> dict:
        # Requiring a JSON content type forces browsers to send a CORS
        # preflight for cross-site requests, which this server never
        # answers. Without this, any web page could POST "text/plain"
        # requests to http://127.0.0.1:8081 without asking permission.
        if self.headers.get_content_type() != "application/json":
            raise ValueError("Content-Type must be application/json")

        content_length = int(
            self.headers.get("Content-Length", "0")
        )

        if content_length <= 0:
            raise ValueError("request body is required")

        if content_length > 16_384:
            raise ValueError("request body too large")

        raw_body = self.rfile.read(content_length)
        data = json.loads(raw_body)

        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")

        return data

    def _tenant(self) -> "tenancy.Tenant | None":
        """The organization context for this request. On error, sends a 500
        and returns None — serving a request without the right tenant
        context (which scope/findings/audit log it may touch) is not safe,
        so callers must stop as soon as this returns None, the same way
        they already stop on ``_need_login()``."""
        try:
            if USERS.enabled():
                session = self._session()
                tenant_id = USERS.tenant_of(session[0]) if session else tenancy.DEFAULT_TENANT
            else:
                tenant_id = tenancy.DEFAULT_TENANT
            return TENANTS.get(tenant_id)
        except TenantError as exc:
            self._send_json(500, {"error": f"tenant configuration error: {exc}"})
            return None

    def _summary(self, tenant: "tenancy.Tenant") -> dict:
        """Everything the dashboard shows, in one call."""
        store = tenant.artifact_store
        results = store.list(limit=50)
        totals = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
        top: list[dict] = []
        for item in results:
            if item["tool"] in ("report", "remediation_plan", "remediation_apply"):
                continue
            try:
                record = store.get(item["id"])
            except ArtifactError:
                continue
            for f in record["data"].get("findings", []):
                if f.get("severity") in totals:
                    totals[f["severity"]] += 1
                    top.append({"severity": f["severity"], "title": f.get("title", "")[:160],
                                "tool": item["tool"], "result": item["id"]})
        rank = {k: i for i, k in enumerate(totals)}
        top.sort(key=lambda f: rank[f["severity"]])
        points = 25 * totals["critical"] + 12 * totals["high"] + 5 * totals["medium"] + totals["low"]
        score = min(100, points)
        label = ("Critical risk" if score >= 75 else "High risk" if score >= 50
                 else "Moderate risk" if score >= 25 else "Low risk")
        latest = next((i for i in results if i["tool"] == "vuln_assess"), None)
        assessment = None
        if latest:
            try:
                data = store.get(latest["id"])["data"]
                host = (data.get("hosts") or ["?"])[0]
                plan_titles = []
                plan_item = next((i for i in results if i["tool"] == "remediation_plan"), None)
                if plan_item:
                    actions = store.get(plan_item["id"])["data"]["plan"]["actions"]
                    plan_titles = [a["title"][:110] for a in actions[:4]]
                recs = []
                for f in data.get("findings", []):
                    rec = (f.get("recommendation") or "").split(". ")[0][:130].rstrip(".")
                    if rec and rec not in recs:
                        recs.append(rec)
                assessment = {
                    "id": latest["id"], "host": str(host)[:60], "created_at": latest["created_at"],
                    "services": [{"port": x["target"].split(":")[-1], "service": x["service"],
                                  "banner": (x.get("banner") or "")[:40]} for x in data.get("services", [])[:8]],
                    "findings": [{"severity": f["severity"], "title": f["title"][:90]} for f in data.get("findings", [])[:4]],
                    "recommendations": plan_titles or recs[:4],
                    "report_id": next((r["id"] for r in results if r["tool"] == "report"), None),
                }
            except (ArtifactError, KeyError, TypeError):
                assessment = None
        ok, message = tenant.audit.verify()
        tools = [{"name": n, "tier": c.get("risk_tier"), "kind": c.get("kind", "network")}
                 for n, c in tenant.engine.policy.get("tools", {}).items()
                 if isinstance(c, dict) and c.get("enabled")]
        return {
            "totals": totals, "top_findings": top[:12],
            "risk": {"score": score, "label": label}, "assessment": assessment,
            "results": [{k: r[k] for k in ("id", "tool", "summary", "created_at")} for r in results[:15]],
            "reports": [r["id"] for r in results if r["tool"] == "report"][:8],
            "pending": [{"request_id": rid, "tool": p.request.tool, "user": p.request.user, "created_at": p.created_at}
                        for rid, p in tenant.queue.pending().items()],
            "audit": {"valid": ok, "message": message},
            "tools": tools,
        }

    def _audit_tail(self, tenant: "tenancy.Tenant", limit: int = 40) -> list[dict]:
        """Last audit entries (a safe subset of fields) for the Audit Logs view."""
        path = tenant.audit.log_path
        try:
            lines = path.read_text(encoding="utf-8").splitlines()[-limit:]
        except OSError:
            return []
        rows = []
        for line in reversed(lines):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            rows.append({k: str(e.get(k, ""))[:80] for k in ("timestamp", "event", "decision", "tool", "user", "role")})
        return rows

    def _evidence_files(self, tenant: "tenancy.Tenant") -> list[dict]:
        """Files the analysis tools may read, as the policy engine sees them."""
        out = []
        for root_id, root in tenant.engine._evidence_roots():
            if not root.is_dir():
                continue
            for item in sorted(root.iterdir())[:200]:
                if item.is_file() and not item.name.startswith(".") and not item.is_symlink():
                    out.append({"path": f"{root_id}/{item.name}", "size": item.stat().st_size})
        return out

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()

        self.wfile.write(body)

    def _send_html(self, body: bytes, csp: str = "default-src 'none'") -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def _tool_request_from(data: dict) -> ToolRequest:
        required = ("user", "role", "tool", "target_host", "target_port")
        if any(field not in data for field in required):
            raise ValueError(
                "user, role, tool, target_host and target_port are required"
            )

        flags = data.get("flags", [])
        if not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags):
            raise ValueError("flags must be a list of strings")
        if data["target_port"] is not None and (
                not isinstance(data["target_port"], int) or isinstance(data["target_port"], bool)):
            raise ValueError("target_port must be an integer")

        params = data.get("params", {})
        if not isinstance(params, dict):
            raise ValueError("params must be an object")

        return ToolRequest(
            user=data["user"],
            role=data["role"],
            tool=data["tool"],
            flags=flags,
            target_host=data["target_host"],
            target_port=data["target_port"],
            params=params,
        )

    def _authenticated_approver(self, data: dict) -> tuple[str, str] | None:
        if USERS.enabled():  # real accounts: the logged-in person is the approver
            return self._session()
        user = data.get("approver_user")
        token = data.get("approver_token")
        expected = APPROVER_TOKENS.get(user) if isinstance(user, str) else None
        role = APPROVERS.get(user) if isinstance(user, str) else None

        if expected is None or role is None or not isinstance(token, str):
            return None
        if not hmac.compare_digest(token, expected):
            return None
        return user, role

    @staticmethod
    def _chat_fields(data: dict) -> tuple[str, str, str]:
        user, role, message = data.get("user"), data.get("role"), data.get("message")
        if not all(isinstance(value, str) and value.strip() for value in (user, role, message)):
            raise ValueError("user, role and message must be non-empty strings")
        if len(message) > 4_000:
            raise ValueError("message is too large")
        return user, role, message

    @staticmethod
    def _run_workflow(tenant: "tenancy.Tenant", user: str, role: str, job: dict) -> dict:
        """Run a multi-step job. Each step is still a normal policy-checked request."""
        wf_kwargs = dict(artifact_store=tenant.artifact_store, audit=tenant.audit,
                         approved_changes_dir=str(tenant.approved_changes_dir))
        if job.get("type") == "verify":
            outcome = workflows.run_verification(tenant.engine, tenant.queue, user=user, role=role,
                                                 vuln_id=job.get("vuln_id", ""), **wf_kwargs)
        else:
            outcome = workflows.run_assessment(tenant.engine, tenant.queue, user=user, role=role,
                                               host=job["host"], port=job["port"], **wf_kwargs)
        steps = outcome["steps"]
        last = steps[-1] if steps else {}
        return {
            "workflow": job.get("type"),
            "ok": outcome["ok"],
            "steps": [{"step": st["step"], "decision": st["decision"], "reason": st["reason"],
                       "artifact_id": st["artifact_id"]} for st in steps],
            "report_id": outcome.get("report_id"),
            "decision": last.get("decision") if outcome["ok"] else (last.get("decision") or "error"),
            "reason": outcome.get("reason") if not outcome["ok"] else "Workflow finished",
            "output": "\n\n".join(f"[{st['step']}]\n{st['output']}" for st in steps if st.get("output")),
        }

    def do_POST(self) -> None:
        if not self._host_allowed():
            self._send_json(403, {"error": "forbidden_host"})
            return

        try:
            data = self._read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(
                400,
                {"error": str(exc)},
            )
            return

        if self.path == "/login":
            username, password = data.get("username"), data.get("password")
            key = f"{self.client_address[0]}|{username}"
            if SESSIONS.throttled(key):
                self._send_json(429, {"error": "too many failed logins; wait a few minutes"})
                return
            role = USERS.verify(username, password) if isinstance(username, str) else None
            if role is None:
                SESSIONS.record_failure(key)
                self._send_json(401, {"error": "wrong username or password"})
                return
            mfa_secret = USERS.mfa_secret(username)
            if mfa_secret is not None:
                # The password already checked out above, so a missing/wrong
                # code here reveals nothing new about the account; it's still
                # throttled the same way wrong passwords are, so the 6-digit
                # code can't be brute-forced either.
                code = data.get("totp")
                if not totp.verify(mfa_secret, code if isinstance(code, str) else ""):
                    SESSIONS.record_failure(key)
                    self._send_json(401, {"error": "missing or incorrect authentication code",
                                           "mfa_required": True})
                    return
            token = SESSIONS.create(username, role)
            body = json.dumps({"user": username, "role": role}).encode()
            cookie = f"session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"
            if TLS_ACTIVE:
                cookie += "; Secure"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/logout":
            SESSIONS.destroy(self._session_token())
            self._send_json(200, {"ok": True})
            return

        if self.path in ("/tool-request", "/chat", "/assess", "/verify", "/approve", "/deny"):
            if self._need_login():
                return

        # ---------------------------------------------------------
        # Tool request
        # ---------------------------------------------------------

        if self.path == "/tool-request":
            tenant = self._tenant()
            if tenant is None:
                return
            try:
                if USERS.enabled():
                    data = {**data, "user": self._session()[0], "role": self._session()[1]}
                request = self._tool_request_from(data)
            except (KeyError, TypeError, ValueError) as exc:
                self._send_json(
                    400,
                    {
                        "error": "invalid tool request",
                        "detail": str(exc),
                    },
                )
                return

            result = handle_request(
                request=request,
                engine=tenant.engine,
                queue=tenant.queue,
                request_id=data.get("request_id"),
                artifact_store=tenant.artifact_store,
                audit=tenant.audit,
                approved_changes_dir=str(tenant.approved_changes_dir),
            )

            self._send_json(200, result)
            return

        # ---------------------------------------------------------
        # Chat: provider may propose, but cannot authorize or execute.
        # ---------------------------------------------------------

        if self.path == "/chat":
            tenant = self._tenant()
            if tenant is None:
                return
            try:
                if USERS.enabled():
                    data = {**data, "user": self._session()[0], "role": self._session()[1]}
                user, role, message = self._chat_fields(data)
                reply = PROVIDER.reply(message)
            except (ValueError, TypeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            except Exception:
                self._send_json(502, {"error": "AI provider unavailable"})
                return

            result = {"message": reply.message, "provider": reply.provider}
            if reply.workflow is not None:
                result.update(self._run_workflow(tenant, user, role, reply.workflow))
            elif reply.proposal is not None:
                request = ToolRequest(user=user, role=role, **reply.proposal)
                result.update(handle_request(request, tenant.engine, tenant.queue,
                                             artifact_store=tenant.artifact_store, audit=tenant.audit,
                                             approved_changes_dir=str(tenant.approved_changes_dir)))
            self._send_json(200, result)
            return

        if self.path in ("/assess", "/verify"):
            tenant = self._tenant()
            if tenant is None:
                return
            try:
                user, role = self._identity(data)
                if not (isinstance(user, str) and user.strip() and isinstance(role, str) and role.strip()):
                    raise ValueError("user and role are required")
                if self.path == "/assess":
                    host, port = data.get("target_host"), data.get("target_port")
                    if not isinstance(host, str) or not isinstance(port, int) or isinstance(port, bool):
                        raise ValueError("target_host (string) and target_port (integer) are required")
                    job = {"type": "assess", "host": host, "port": port}
                else:
                    job = {"type": "verify", "vuln_id": str(data.get("vuln_id", ""))}
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, self._run_workflow(tenant, user, role, job))
            return

        # ---------------------------------------------------------
        # Approval
        # ---------------------------------------------------------

        if self.path == "/approve":
            request_id = data.get("request_id")
            approver_user = data.get("approver_user")
            approver_token = data.get("approver_token")

            if not request_id or not (approver_user or USERS.enabled()):
                self._send_json(
                    400,
                    {
                        "error": (
                            "request_id, approver_user and "
                            "approver_token are required"
                        ),
                    },
                )
                return

            authenticated = self._authenticated_approver(data)

            if authenticated is None:
                self._send_json(
                    403,
                    {
                        "error": "approver authentication failed",
                    },
                )
                return

            approver_user, approver_role = authenticated
            tenant = self._tenant()
            if tenant is None:
                return

            from router import approve_request

            result = approve_request(
                request_id=request_id,
                approver_user=approver_user,
                approver_role=approver_role,
                engine=tenant.engine,
                queue=tenant.queue,
                artifact_store=tenant.artifact_store,
                audit=tenant.audit,
                approved_changes_dir=str(tenant.approved_changes_dir),
            )

            self._send_json(200, result)
            return

        # ---------------------------------------------------------
        # Denial
        # ---------------------------------------------------------

        if self.path == "/deny":
            request_id = data.get("request_id")
            approver_user = data.get("approver_user")
            approver_token = data.get("approver_token")

            if not request_id or not ((approver_user and approver_token) or USERS.enabled()):
                self._send_json(
                    400,
                    {
                        "error": (
                            "request_id and approver_user are required"
                        ),
                    },
                )
                return

            authenticated = self._authenticated_approver(data)

            if authenticated is None:
                self._send_json(
                    403,
                    {
                        "error": "approver authentication failed",
                    },
                )
                return

            approver_user, approver_role = authenticated
            tenant = self._tenant()
            if tenant is None:
                return

            from router import deny_request

            result = deny_request(
                request_id=request_id,
                approver_user=approver_user,
                approver_role=approver_role,
                engine=tenant.engine,
                queue=tenant.queue,
                audit=tenant.audit,
            )

            self._send_json(200, result)
            return

        self._send_json(
            404,
            {"error": "not_found"},
        )

    def do_GET(self) -> None:
        if not self._host_allowed():
            self._send_json(403, {"error": "forbidden_host"})
            return

        path = self.path.split("?", 1)[0]

        if path == "/":
            nonce = secrets.token_urlsafe(16)
            self._send_html(CHAT_PAGE.replace("__NONCE__", nonce).encode("utf-8"),
                            "default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; "
                            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
                            % (nonce, nonce))
            return

        if path == "/whoami":
            session = self._session()
            self._send_json(200, {"login_required": USERS.enabled(),
                                  "user": session[0] if session else None,
                                  "role": session[1] if session else None,
                                  "tenant": USERS.tenant_of(session[0]) if session else None})
            return

        if path in ("/evidence", "/artifacts", "/pending", "/summary", "/audit-log") or path.startswith(("/artifacts/", "/reports/")):
            if self._need_login():
                return

        if path in ("/audit-log", "/summary", "/evidence", "/artifacts", "/pending") or path.startswith(("/artifacts/", "/reports/")):
            tenant = self._tenant()
            if tenant is None:
                return

        if path == "/audit-log":
            self._send_json(200, {"entries": self._audit_tail(tenant)})
            return

        if path == "/summary":
            self._send_json(200, self._summary(tenant))
            return

        if path == "/evidence":
            self._send_json(200, {"files": self._evidence_files(tenant)})
            return

        if path == "/artifacts":
            self._send_json(200, {"results": tenant.artifact_store.list(limit=50)})
            return

        if path.startswith("/artifacts/"):
            try:
                record = tenant.artifact_store.get(path[len("/artifacts/"):])
            except ArtifactError as exc:
                self._send_json(404, {"error": str(exc)})
                return
            if record["tool"] == "report":  # the HTML/Markdown are served at /reports/
                record = {**record, "data": {"sources": record["data"].get("sources", [])}}
            self._send_json(200, record)
            return

        if path.startswith("/reports/"):
            name = path[len("/reports/"):]
            artifact_id, _, ext = name.rpartition(".")
            try:
                record = tenant.artifact_store.get(artifact_id)
                if record["tool"] != "report" or ext not in ("html", "md"):
                    raise ArtifactError("No report with that id")
            except ArtifactError as exc:
                self._send_json(404, {"error": str(exc)})
                return
            body = record["data"]["html" if ext == "html" else "markdown"].encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8" if ext == "html" else "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/health":
            self._send_json(
                200,
                {"status": "ok"},
            )
            return

        if path == "/pending":
            self._send_json(
                200,
                {
                    "requests": list(tenant.queue.pending().keys()),
                },
            )
            return

        self._send_json(
            404,
            {"error": "not_found"},
        )

    def log_message(self, format: str, *args) -> None:
        # Keep the demo server output quiet.
        return


def main() -> None:
    global TLS_ACTIVE
    server = ThreadingHTTPServer(
        ("127.0.0.1", 8081),
        APIHandler,
    )

    if TLS_CERT_FILE and TLS_KEY_FILE:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            context.load_cert_chain(certfile=TLS_CERT_FILE, keyfile=TLS_KEY_FILE)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            TLS_ACTIVE = True
        except (FileNotFoundError, ssl.SSLError, OSError) as exc:
            print(f"TLS_CERT_FILE/TLS_KEY_FILE set but could not be loaded ({exc});"
                  " falling back to plain HTTP.")
    elif TLS_CERT_FILE or TLS_KEY_FILE:
        print("Both TLS_CERT_FILE and TLS_KEY_FILE must be set to enable HTTPS;"
              " falling back to plain HTTP.")

    scheme = "https" if TLS_ACTIVE else "http"
    print(f"Secure API listening on {scheme}://127.0.0.1:8081" + (" (TLS enabled)" if TLS_ACTIVE else ""))

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
