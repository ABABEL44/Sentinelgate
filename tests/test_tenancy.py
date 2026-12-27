"""Multi-tenant isolation (api/tenancy.py).

The property under test throughout this file is simple to state and easy to
get wrong: nothing one organization's account does should ever be visible
to, or affect, another organization. Every test below exercises that from a
different angle — scope, artifacts, audit log, and the account layer.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from api import auth, tenancy
from policy_engine import ToolRequest
from tool_router import router
from tool_router.artifacts import ArtifactError


@pytest.fixture()
def registry(tmp_path) -> tenancy.TenantRegistry:
    return tenancy.TenantRegistry(root=tmp_path / "tenants")


def test_create_scaffolds_an_isolated_tenant_with_empty_scope(registry):
    tenant = registry.create("acme-corp")
    assert tenant.tenant_id == "acme-corp"
    assert tenant.engine.policy["scope"]["targets"] == []
    assert tenant.artifact_store.directory.is_dir()
    assert tenant.approved_changes_dir.parent.name == "acme-corp"
    # Tool/approval/role rules are shared with the project's base policy,
    # not reinvented per tenant.
    assert tenant.engine.policy["tools"]["nmap"]["risk_tier"] == "low"
    assert tenant.engine.policy["approval"]["approvers"]


def test_create_rejects_bad_ids_and_the_reserved_default_name(registry):
    with pytest.raises(tenancy.TenantError):
        registry.create("default")
    with pytest.raises(tenancy.TenantError):
        registry.create("Has Spaces")
    with pytest.raises(tenancy.TenantError):
        registry.create("1starts-with-digit")


def test_create_rejects_a_tenant_id_that_already_exists(registry):
    registry.create("acme-corp")
    with pytest.raises(tenancy.TenantError):
        registry.create("acme-corp")


def test_get_unknown_tenant_raises(registry):
    with pytest.raises(tenancy.TenantError):
        registry.get("no-such-tenant")


def test_get_default_without_registering_it_raises(registry):
    # The default tenant must be registered explicitly by the caller (the
    # API server does this at startup); the registry never invents it.
    with pytest.raises(tenancy.TenantError):
        registry.get("default")


def test_scope_change_for_one_tenant_never_touches_another(registry):
    acme = registry.create("acme-corp")
    globex = registry.create("globex")
    registry.add_scope_target("acme-corp", {
        "id": "acme-web", "hosts": ["10.50.0.0/24"], "allowed_ports": [80, 443],
        "expires_at": "2030-01-01T00:00:00Z",
    })
    acme = registry.get("acme-corp")  # reloaded after the scope edit
    globex = registry.get("globex")

    ok_acme, _ = acme.engine.check_target_scope("10.50.0.12", 80)
    ok_globex, reason_globex = globex.engine.check_target_scope("10.50.0.12", 80)
    assert ok_acme is True
    assert ok_globex is False
    assert "not covered by any active scope entry" in reason_globex


def test_add_scope_target_refuses_to_edit_the_default_tenant(registry):
    with pytest.raises(tenancy.TenantError):
        registry.add_scope_target("default", {"id": "x", "hosts": [], "allowed_ports": [],
                                               "expires_at": "2030-01-01T00:00:00Z"})


def test_artifacts_saved_for_one_tenant_are_not_readable_from_another(registry):
    acme = registry.create("acme-corp")
    globex = registry.create("globex")
    record = acme.artifact_store.save(
        tool="nmap", user="jane", role="analyst", request_id="r1",
        target={"host": "10.50.0.12", "port": 8080}, summary="test scan", data={"output": "..."})

    # Readable from the tenant that saved it...
    assert acme.artifact_store.get(record["id"])["summary"] == "test scan"
    # ...but not from the other tenant's store, because it physically lives
    # in a different directory.
    with pytest.raises(ArtifactError):
        globex.artifact_store.get(record["id"])


def test_audit_logs_are_separate_files_per_tenant(registry):
    acme = registry.create("acme-corp")
    globex = registry.create("globex")
    assert acme.audit.log_path != globex.audit.log_path
    acme.audit.append({"event": "test", "tool": "nmap"})
    assert acme.audit.log_path.exists()
    assert not globex.audit.log_path.exists()


def test_handle_request_denies_a_scan_outside_the_calling_tenants_scope(registry, monkeypatch):
    acme = registry.create("acme-corp")
    globex = registry.create("globex")
    registry.add_scope_target("acme-corp", {
        "id": "acme-web", "hosts": ["10.50.0.0/24"], "allowed_ports": [8080],
        "expires_at": "2030-01-01T00:00:00Z",
    })
    acme = registry.get("acme-corp")

    class Attestor:
        def attest(self):
            return None

    monkeypatch.setattr(router, "DockerSandboxAttestor", Attestor)
    monkeypatch.setitem(router.ADAPTERS, "nmap", lambda request: "Nmap scan report for 10.50.0.12\n")

    request = ToolRequest(user="jane", role="analyst", tool="nmap", flags=["-sV"],
                          target_host="10.50.0.12", target_port=8080)

    allowed = router.handle_request(request, acme.engine, acme.queue,
                                    artifact_store=acme.artifact_store, audit=acme.audit)
    assert allowed["decision"] == "allow"
    assert allowed["artifact_id"] is not None

    denied = router.handle_request(request, globex.engine, globex.queue,
                                   artifact_store=globex.artifact_store, audit=globex.audit)
    assert denied["decision"] == "deny"
    assert "not covered by any active scope entry" in denied["result"]

    # And globex's own artifact store/audit log stayed completely empty —
    # nothing from acme's allowed scan leaked into it.
    assert globex.artifact_store.list(limit=10) == []


def test_list_ids_reflects_tenants_created_on_disk(registry):
    assert registry.list_ids() == []
    registry.create("acme-corp")
    registry.create("globex")
    assert registry.list_ids() == ["acme-corp", "globex"]


def test_accounts_default_to_the_default_tenant(tmp_path):
    store = auth.UserStore(tmp_path / "users.json")
    store.add("jane", "analyst", "a-long-enough-password")
    assert store.tenant_of("jane") == "default"


def test_accounts_can_belong_to_a_named_tenant(tmp_path):
    store = auth.UserStore(tmp_path / "users.json")
    store.add("jane", "analyst", "a-long-enough-password", tenant_id="acme-corp")
    store.add("bob", "analyst", "another-long-password", tenant_id="globex")
    assert store.tenant_of("jane") == "acme-corp"
    assert store.tenant_of("bob") == "globex"
    # The password/role checks still work independently of tenant.
    assert store.verify("jane", "a-long-enough-password") == "analyst"


def test_add_rejects_an_invalid_tenant_id(tmp_path):
    store = auth.UserStore(tmp_path / "users.json")
    with pytest.raises(auth.AuthError):
        store.add("jane", "analyst", "a-long-enough-password", tenant_id="Not Valid")


def test_tenant_of_unknown_user_is_default(tmp_path):
    store = auth.UserStore(tmp_path / "users.json")
    assert store.tenant_of("nobody") == "default"
