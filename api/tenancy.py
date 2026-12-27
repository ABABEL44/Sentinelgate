"""Multi-tenant support: one SentinelGate install, several isolated organizations.

Each tenant (organization) gets its own:
  * scope (which hosts/ports it may ever scan — policy.yaml's scope.targets)
  * evidence folder (which log/pcap/file samples it may read)
  * artifact store (its saved scans, findings, plans and reports)
  * audit log (its own tamper-evident decision trail)
  * approval queue and exported-fix-script folder

Tool enablement, risk tiers and the approval workflow (policy.yaml's
``tools``/``approval``/``roles``/``memory`` sections) are shared and
centrally maintained across every tenant: a security rule tightened once
applies to all organizations immediately, same as it always has. Only scope
and evidence are tenant-specific, because those are the only things that
differ per organization.

The special tenant id "default" is the single-tenant layout this project has
always used — policy/policy.yaml, artifacts/, logs/audit.log,
data/approvals.json, approved_changes/ — left exactly where they already
are. Every existing deployment, script and test keeps working unchanged
whether or not any other tenant is ever created. A brand-new tenant gets its
own folder under data/tenants/<tenant_id>/ instead.

Known gap: this is process-wide isolation, not OS-level isolation. All
tenants' code runs in the same Python process and the same sandbox network.
A bug in this module could in principle serve the wrong tenant's data to the
wrong request; there is no separate kernel/container boundary between
tenants in this release. For a deployment where organizations must never
share even a compromised process, run one SentinelGate instance per
organization instead (same binaries, separate host/VM, separate policy.yaml)
rather than relying on this module alone.
"""

from __future__ import annotations

import copy
import os
import re
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
for _path in (ROOT, ROOT / "policy", ROOT / "tool_router"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from audit.audit_log import AuditLogger
from policy_engine import PolicyEngine
from tool_router.artifacts import ArtifactStore
from router import ApprovalQueue  # bare "router", same module instance api/server.py uses
TENANTS_ROOT = Path(os.environ.get("TENANTS_ROOT") or ROOT / "data" / "tenants")
SCHEMA_PATH = ROOT / "policy" / "policy.schema.json"
DEFAULT_TENANT = "default"
TENANT_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")


class TenantError(ValueError):
    pass


@dataclass(frozen=True)
class Tenant:
    tenant_id: str
    engine: PolicyEngine
    queue: ApprovalQueue
    artifact_store: ArtifactStore
    audit: AuditLogger
    approved_changes_dir: Path


def _tenant_dir(tenant_id: str, root: Path) -> Path:
    return root / tenant_id


class TenantRegistry:
    """Loads and caches each tenant's resource bundle.

    Call :meth:`register` once at startup for the "default" tenant (whose
    resources the caller already built the usual single-tenant way), and
    :meth:`create` once per new organization. After that, :meth:`get` is a
    cheap, thread-safe lookup — the engine/store/audit for a tenant are
    built once and reused, not reopened per request.
    """

    def __init__(self, root: Path | None = None) -> None:
        self._root = Path(root) if root is not None else TENANTS_ROOT
        self._cache: dict[str, Tenant] = {}
        self._lock = threading.Lock()

    def register(self, tenant: Tenant) -> None:
        with self._lock:
            self._cache[tenant.tenant_id] = tenant

    def list_ids(self) -> list[str]:
        with self._lock:
            known = set(self._cache)
        if self._root.is_dir():
            known |= {p.name for p in self._root.iterdir()
                      if p.is_dir() and (p / "policy.yaml").is_file()}
        return sorted(known)

    def get(self, tenant_id: str | None) -> Tenant:
        tenant_id = tenant_id or DEFAULT_TENANT
        with self._lock:
            cached = self._cache.get(tenant_id)
        if cached is not None:
            return cached
        if tenant_id == DEFAULT_TENANT:
            raise TenantError("The default tenant was not registered at startup")
        if not TENANT_ID_RE.match(tenant_id):
            raise TenantError(f"Invalid tenant id: {tenant_id!r}")
        tenant_dir = _tenant_dir(tenant_id, self._root)
        policy_path = tenant_dir / "policy.yaml"
        if not policy_path.is_file():
            raise TenantError(f"No such tenant: {tenant_id!r}")
        tenant = self._load(tenant_id, tenant_dir)
        with self._lock:
            self._cache.setdefault(tenant_id, tenant)
            return self._cache[tenant_id]

    def _load(self, tenant_id: str, tenant_dir: Path) -> Tenant:
        return Tenant(
            tenant_id=tenant_id,
            engine=PolicyEngine(tenant_dir / "policy.yaml", SCHEMA_PATH),
            queue=ApprovalQueue(path=tenant_dir / "approvals.json"),
            artifact_store=ArtifactStore(directory=tenant_dir / "artifacts"),
            audit=AuditLogger(log_path=tenant_dir / "audit.log"),
            approved_changes_dir=tenant_dir / "approved_changes",
        )

    def create(self, tenant_id: str, *, base_policy_path: Path | None = None) -> Tenant:
        """Scaffold a brand-new tenant with an empty scope (no scan targets
        yet — add one with ``add_scope_target`` before anyone can scan
        anything) and the same tool/approval/role rules every tenant shares.
        """
        if not TENANT_ID_RE.match(tenant_id):
            raise TenantError(
                "Tenant id: 2-48 chars, lowercase letters, digits, _ or -, starting with a letter")
        if tenant_id == DEFAULT_TENANT:
            raise TenantError("'default' is reserved for the original single-tenant layout")
        tenant_dir = _tenant_dir(tenant_id, self._root)
        if tenant_dir.exists():
            raise TenantError(f"Tenant {tenant_id!r} already exists")

        base_path = base_policy_path or (ROOT / "policy" / "policy.yaml")
        base_policy = yaml.safe_load(base_path.read_text(encoding="utf-8"))
        policy = copy.deepcopy(base_policy)
        # Scope and evidence are the only tenant-specific parts of the
        # policy; everything else (tools, approval, roles, memory, logging)
        # stays identical to the shared base so a central hardening change
        # covers every tenant without editing each one by hand.
        policy["scope"] = {"targets": [], "deny_by_default": True}
        policy["evidence"] = {"roots": [{"id": "evidence", "path": "evidence"}],
                              "max_file_bytes": base_policy.get("evidence", {}).get(
                                  "max_file_bytes", 10 * 1024 * 1024)}

        tenant_dir.mkdir(parents=True)
        (tenant_dir / "evidence").mkdir()
        (tenant_dir / "artifacts").mkdir()
        (tenant_dir / "approved_changes").mkdir()
        (tenant_dir / "policy.yaml").write_text(
            yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")

        tenant = self._load(tenant_id, tenant_dir)
        with self._lock:
            self._cache[tenant_id] = tenant
        return tenant

    def add_scope_target(self, tenant_id: str, target: dict[str, Any]) -> None:
        """Append one scope entry (see policy.yaml's own comments for the
        shape: id, description, hosts/hostnames, allowed_ports, expires_at)
        to a tenant's policy and reload its engine. This is the only
        supported way to let a tenant's analysts scan a new host — nothing
        runs against a host that isn't listed here with an expiry date."""
        tenant = self.get(tenant_id)
        if tenant_id == DEFAULT_TENANT:
            raise TenantError("Edit policy/policy.yaml directly for the default tenant")
        policy_path = _tenant_dir(tenant_id, self._root) / "policy.yaml"
        policy = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        policy.setdefault("scope", {}).setdefault("targets", []).append(target)
        policy_path.write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")
        tenant.engine.reload()


def _cmd_create(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: python -m api.tenancy create <tenant_id>")
        return 2
    try:
        TenantRegistry().create(argv[2])
    except TenantError as exc:
        print(f"Error: {exc}")
        return 1
    print(f"Created tenant '{argv[2]}' with an empty scope under data/tenants/{argv[2]}/.")
    print("Next: add at least one account for it (python -m api.auth add <user> <role> "
          f"--tenant {argv[2]}) and at least one scope target before anyone can scan anything.")
    return 0


def _cmd_list(argv: list[str]) -> int:
    ids = TenantRegistry().list_ids()
    print("\n".join(ids) if ids else "(no tenants other than 'default' yet)")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "create":
        return _cmd_create(argv)
    if len(argv) >= 2 and argv[1] == "list":
        return _cmd_list(argv)
    print("usage:")
    print("  python -m api.tenancy create <tenant_id>")
    print("  python -m api.tenancy list")
    return 2


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv))
