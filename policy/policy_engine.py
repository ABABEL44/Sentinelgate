"""
policy_engine.py
=================
Reference implementation of the Policy Engine described in policy.yaml.

This module does NOT execute any security tools itself. Its only job is to
answer one question for the Tool Router: "Is this specific request allowed,
and if so, does it need human approval first?"

Design principles:
- Default-deny: anything not explicitly permitted is rejected.
- Fail closed: any parsing/validation error blocks the request rather than
  allowing it.
- Every decision is returned as a structured Decision object suitable for
  the immutable audit log — never just True/False.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

try:
    import jsonschema
    _HAS_JSONSCHEMA = True
except ImportError:  # pragma: no cover
    _HAS_JSONSCHEMA = False


class RiskTier(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


TOOL_KINDS = ("network", "evidence", "derived")
ARTIFACT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
DEFAULT_MAX_EVIDENCE_BYTES = 10 * 1024 * 1024


class Verdict(str, Enum):
    ALLOW = "allow"
    ALLOW_PENDING_APPROVAL = "allow_pending_approval"
    DENY = "deny"


@dataclass
class ToolRequest:
    """What the AI model / Tool Router wants to do."""
    user: str
    role: str
    tool: str
    flags: list[str]
    target_host: str
    target_port: int | None = None
    # Extra arguments for tools that do not scan a network target, such as
    # an evidence file path or the ids of earlier results. Every key must be
    # listed in the tool's ``allowed_params`` in policy.yaml.
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class Decision:
    """What the Policy Engine decided, ready to hand to the logger."""
    timestamp: str
    user: str
    role: str
    tool: str
    verdict: Verdict
    reason: str
    risk_tier: RiskTier | None = None
    policy_version: int | None = None

    def to_log_row(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "user": self.user,
            "role": self.role,
            "request": self.tool,
            "tools_used": self.tool if self.verdict == Verdict.ALLOW else "",
            "decision": self.verdict.value,
            "result": self.reason,
            "policy_version": self.policy_version,
        }


class PolicyViolation(Exception):
    """Raised for malformed policy files — fails closed by design."""


class PolicyEngine:
    def __init__(self, policy_path: str | Path, schema_path: str | Path):
        self.policy_path = Path(policy_path)
        self.schema_path = Path(schema_path)
        self.policy: dict[str, Any] = {}
        self._load_and_validate()

    # -- loading ------------------------------------------------------------

    def _load_and_validate(self) -> None:
        try:
            with open(self.policy_path) as f:
                policy = yaml.safe_load(f)
            with open(self.schema_path) as f:
                schema = yaml.safe_load(f) if self.schema_path.suffix in (".yml", ".yaml") \
                    else __import__("json").load(f)
        except (OSError, yaml.YAMLError) as e:
            raise PolicyViolation(f"Could not load policy files: {e}") from e

        if _HAS_JSONSCHEMA:
            try:
                jsonschema.validate(instance=policy, schema=schema)
            except jsonschema.ValidationError as e:
                raise PolicyViolation(f"policy.yaml failed schema validation: {e.message}") from e
        else:  # pragma: no cover
            # jsonschema not installed — fail loud rather than silently
            # skip validation, since this is a security-critical config.
            import warnings
            warnings.warn(
                "jsonschema not installed — policy.yaml schema validation "
                "SKIPPED. Install `jsonschema` before running in any "
                "non-trivial environment: pip install jsonschema",
                RuntimeWarning,
            )

        self.policy = policy

    def reload(self) -> None:
        """Hot-reload the policy file. Call this on a file-change watcher
        so scope/tool changes take effect without restarting the service."""
        self._load_and_validate()

    # -- core evaluation ------------------------------------------------------

    def evaluate(self, request: ToolRequest) -> Decision:
        now = datetime.now(timezone.utc).isoformat()
        version = self.policy["policy_version"]

        def deny(reason: str, tier: RiskTier | None = None) -> Decision:
            return Decision(now, request.user, request.role, request.tool,
                             Verdict.DENY, reason, tier, version)

        validation_error = self._validate_common(request)
        if validation_error:
            return deny(validation_error)

        # Network tools (and unknown tools, which are denied below) are
        # validated exactly as before: a host and a port are required.
        tool_cfg = self.policy["tools"].get(request.tool)
        kind = self._tool_kind(tool_cfg)
        if kind == "network":
            validation_error = self._validate_network_target(request)
            if validation_error:
                return deny(validation_error)

        # Sandbox attestation happens in the router immediately before an
        # adapter runs. Keeping policy evaluation pure allows queued requests
        # to be safely re-evaluated before approval.

        # 1. Tool must be explicitly listed and enabled. Policy keys that are
        # settings rather than tools (such as deny_unlisted_tools) are not
        # tools and are never runnable.
        if not isinstance(tool_cfg, dict) or not tool_cfg.get("enabled", False):
            return deny(f"Tool '{request.tool}' is not enabled in policy")

        risk_tier = RiskTier(tool_cfg["risk_tier"])
        if risk_tier == RiskTier.CRITICAL:
            return deny(f"Tool '{request.tool}' is tier CRITICAL — never permitted", risk_tier)

        # 3. Flags must be on the allowlist and not on the denylist. Analysis
        # tools take no flags at all.
        if kind != "network" and request.flags:
            return deny(f"Tool '{request.tool}' does not accept flags", risk_tier)
        allowed_flags = set(tool_cfg.get("allowed_flags", []))
        denied_flags = set(tool_cfg.get("denied_flags", []))
        for flag in request.flags:
            base_flag = flag.split("=")[0]
            if base_flag in denied_flags:
                return deny(f"Flag '{flag}' is explicitly denied for {request.tool}", risk_tier)
            if allowed_flags and base_flag not in allowed_flags:
                return deny(f"Flag '{flag}' is not on the allowlist for {request.tool}", risk_tier)

        # 3b. Params must be on the tool's allowlist and well formed.
        params_error = self._validate_params(request, tool_cfg, kind)
        if params_error:
            return deny(params_error, risk_tier)

        # 4. The target must be allowed: a network target must be in scope
        # (host + port + not expired); evidence must be a file inside an
        # approved evidence folder; derived tools work on earlier results,
        # whose targets the router re-checks against scope before running.
        if kind == "network":
            scope_ok, scope_reason = self._check_scope(request)
            if not scope_ok:
                return deny(scope_reason, risk_tier)
        elif kind == "evidence":
            resolved, evidence_reason = self.resolve_evidence(request.params.get("path"))
            if resolved is None:
                return deny(evidence_reason, risk_tier)

        # 5. Role must be permitted to run this tier
        if not self._role_can_run(request.role, risk_tier):
            return deny(f"Role '{request.role}' is not permitted to run {risk_tier.value}-tier tools", risk_tier)

        # 6. Route to auto-allow vs approval queue based on tier
        approval_cfg = self.policy["approval"]
        if risk_tier.value in approval_cfg.get("auto_allow_tiers", []):
            return Decision(now, request.user, request.role, request.tool,
                             Verdict.ALLOW, "Auto-allowed (low risk, in scope)", risk_tier, version)

        if risk_tier.value in approval_cfg.get("require_human_approval_tiers", []):
            return Decision(now, request.user, request.role, request.tool,
                             Verdict.ALLOW_PENDING_APPROVAL,
                             "Requires human approval before execution", risk_tier, version)

        # medium tier: allowed, but flagged for prominent logging by the caller
        return Decision(now, request.user, request.role, request.tool,
                         Verdict.ALLOW, "Auto-allowed (medium risk — logged prominently)",
                         risk_tier, version)

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _tool_kind(tool_cfg: Any) -> str:
        if isinstance(tool_cfg, dict):
            kind = tool_cfg.get("kind", "network")
            return kind if kind in TOOL_KINDS else "invalid"
        return "network"

    @staticmethod
    def _validate_common(request: ToolRequest) -> str | None:
        if not isinstance(request.user, str) or not request.user.strip():
            return "Request user must be a non-empty string"
        if not isinstance(request.role, str) or not request.role.strip():
            return "Request role must be a non-empty string"
        if not isinstance(request.tool, str) or not request.tool.strip():
            return "Request tool must be a non-empty string"
        if not isinstance(request.flags, list) or not all(isinstance(flag, str) for flag in request.flags):
            return "Request flags must be a list of strings"
        if not isinstance(request.params, dict) or not all(isinstance(key, str) for key in request.params):
            return "Request params must be an object with string keys"
        return None

    @staticmethod
    def _validate_network_target(request: ToolRequest) -> str | None:
        if not isinstance(request.target_host, str) or not request.target_host.strip():
            return "Request target_host must be a non-empty string"
        if not isinstance(request.target_port, int) or isinstance(request.target_port, bool):
            return "Request target_port must be an integer"
        if not 1 <= request.target_port <= 65535:
            return "Request target_port must be between 1 and 65535"
        return None

    @classmethod
    def _validate_request(cls, request: ToolRequest) -> str | None:
        """Full validation for a network request (kept for compatibility)."""
        return cls._validate_common(request) or cls._validate_network_target(request)

    @staticmethod
    def _validate_params(request: ToolRequest, tool_cfg: dict, kind: str) -> str | None:
        if kind == "invalid":
            return f"Tool '{request.tool}' has an invalid kind in policy"

        allowed = set(tool_cfg.get("allowed_params", []))
        for key in request.params:
            if key not in allowed:
                return f"Param '{key}' is not allowed for {request.tool}"

        params = request.params
        if "path" in params and (not isinstance(params["path"], str) or len(params["path"]) > 255):
            return "Param 'path' must be a string of at most 255 characters"
        if "year" in params and (
            not isinstance(params["year"], int) or isinstance(params["year"], bool)
            or not 2000 <= params["year"] <= 2100
        ):
            return "Param 'year' must be an integer between 2000 and 2100"
        if "title" in params and (
            not isinstance(params["title"], str) or len(params["title"]) > 120
            or any(ord(ch) < 32 for ch in params["title"])
        ):
            return "Param 'title' must be plain text of at most 120 characters"
        if "compare_to" in params and (
            not isinstance(params["compare_to"], str) or not ARTIFACT_ID_RE.match(params["compare_to"])
        ):
            return "Param 'compare_to' must be a result id"
        if "artifact_ids" in params:
            ids = params["artifact_ids"]
            if (
                not isinstance(ids, list) or not 1 <= len(ids) <= 10
                or not all(isinstance(i, str) and ARTIFACT_ID_RE.match(i) for i in ids)
            ):
                return "Param 'artifact_ids' must be a list of 1 to 10 result ids"

        if kind == "evidence" and "path" not in params:
            return f"Tool '{request.tool}' requires a 'path' param"
        if kind == "derived" and "artifact_ids" not in params:
            return f"Tool '{request.tool}' requires an 'artifact_ids' param"
        return None

    # -- evidence files -------------------------------------------------------

    def _evidence_roots(self) -> list[tuple[str, Path]]:
        roots = []
        for entry in self.policy.get("evidence", {}).get("roots", []):
            path = Path(entry["path"])
            if not path.is_absolute():
                path = self.policy_path.resolve().parent / path
            roots.append((entry["id"], path.resolve()))
        return roots

    def resolve_evidence(self, rel: object) -> tuple[Path | None, str]:
        """Map a user-supplied evidence name to a real file, or explain why not.

        Only regular files inside the approved evidence folders can be read.
        Absolute paths, '..', hidden names and symlinks that leave the folder
        are all refused. The router calls this again right before reading.
        """
        if not isinstance(rel, str) or not rel.strip():
            return None, "Evidence path must be a non-empty string"
        if len(rel) > 255 or "\x00" in rel or "\\" in rel:
            return None, "Evidence path is not valid"
        if rel.startswith("/"):
            return None, "Evidence path must be relative to an approved evidence folder"
        parts = rel.split("/")
        if any(part in ("", ".", "..") or part.startswith(".") for part in parts):
            return None, "Evidence path may not contain '.', '..', empty or hidden parts"

        roots = self._evidence_roots()
        if not roots:
            return None, "No evidence folders are configured in policy"

        # "<folder id>/<file>" selects a folder; otherwise folders are tried in order.
        ids = {root_id for root_id, _ in roots}
        if len(parts) > 1 and parts[0] in ids:
            roots = [(rid, rp) for rid, rp in roots if rid == parts[0]]
            parts = parts[1:]

        max_bytes = self.policy.get("evidence", {}).get("max_file_bytes", DEFAULT_MAX_EVIDENCE_BYTES)
        for _, root in roots:
            try:
                real = (root.joinpath(*parts)).resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            if not real.is_relative_to(root):
                return None, "Evidence path leaves the approved evidence folder"
            if not real.is_file():
                return None, "Evidence path is not a regular file"
            if real.stat().st_size > max_bytes:
                return None, f"Evidence file is larger than the {max_bytes} byte limit"
            return real, "ok"
        return None, "Evidence file not found in any approved evidence folder"

    def check_target_scope(self, host: str, port: int | None) -> tuple[bool, str]:
        """Is this network target in an active scope entry? Used by the router
        to re-check the targets of earlier results before a derived tool runs."""
        return self._check_scope(ToolRequest("scope-check", "scope-check", "scope-check", [], host, port))

    def _role_can_run(self, role: str, tier: RiskTier) -> bool:
        tier_order = [RiskTier.LOW, RiskTier.MEDIUM, RiskTier.HIGH, RiskTier.CRITICAL]
        for approver in self.policy["approval"].get("approvers", []):
            if approver["role"] == role:
                max_tier = RiskTier(approver["can_approve_up_to"])
                return tier_order.index(tier) <= tier_order.index(max_tier)
        return False

    def _check_scope(self, request: ToolRequest) -> tuple[bool, str]:
        targets = self.policy["scope"].get("targets", [])
        now = datetime.now(timezone.utc)

        for target in targets:
            expires = datetime.fromisoformat(target["expires_at"].replace("Z", "+00:00"))
            if now > expires:
                continue  # expired scope entry, skip

            host_match = False
            for cidr in target.get("hosts", []):
                try:
                    if ipaddress.ip_address(request.target_host) in ipaddress.ip_network(cidr):
                        host_match = True
                        break
                except ValueError:
                    continue
            if not host_match and request.target_host in target.get("hostnames", []):
                host_match = True

            if host_match:
                if request.target_port and request.target_port not in target.get("allowed_ports", []):
                    return False, f"Port {request.target_port} not in scope for target '{target['id']}'"
                return True, "In scope"

        return False, f"Target '{request.target_host}' is not covered by any active scope entry"

    # -- memory scrubbing -----------------------------------------------------

    def scrub_for_memory(self, text: str) -> str:
        """Redact anything matching never_store_patterns before it is
        written to the memory database. Call this on every field before
        persisting, not just once on the whole payload."""
        patterns = self.policy["memory"].get("never_store_patterns", [])
        for pattern in patterns:
            text = re.sub(pattern + r"\S*", "[REDACTED]", text)
        return text


# ---------------------------------------------------------------------------
# Example usage (Tool Router would call this, not run this file directly)
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    engine = PolicyEngine("policy.yaml", "policy.schema.json")

    req = ToolRequest(
        user="analyst_jane",
        role="analyst",
        tool="nmap",
        flags=["-sV", "-p"],
        target_host="10.50.0.12",
        target_port=443,
    )

    decision = engine.evaluate(req)
    print(decision.to_log_row())
