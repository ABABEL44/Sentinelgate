"""Policy rules for evidence files and derived (artifact-based) tools."""

import os
from pathlib import Path
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "policy"))

from policy_engine import PolicyEngine, ToolRequest, Verdict

GOOD_ID = "a" * 32


@pytest.fixture
def env(tmp_path):
    """A policy whose evidence folders live in a temporary directory."""
    evidence = tmp_path / "evidence"
    samples = tmp_path / "samples"
    outside = tmp_path / "outside"
    for folder in (evidence, samples, outside):
        folder.mkdir()

    (evidence / "auth.log").write_text("hello\n")
    (evidence / "sub").mkdir()
    (evidence / "sub" / "deep.log").write_text("deep\n")
    (samples / "demo.log").write_text("demo\n")
    (outside / "secret.txt").write_text("top secret\n")

    policy = yaml.safe_load((ROOT / "policy" / "policy.yaml").read_text())
    policy["evidence"] = {
        "roots": [
            {"id": "evidence", "path": str(evidence)},
            {"id": "samples", "path": str(samples)},
        ],
        "max_file_bytes": 1000,
    }
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(yaml.safe_dump(policy))

    engine = PolicyEngine(policy_path, ROOT / "policy" / "policy.schema.json")
    return engine, evidence, outside


def evidence_request(path, role="analyst", tool="log_analyze", **extra):
    return ToolRequest(
        user="u", role=role, tool=tool, flags=[],
        target_host="", target_port=None,
        params={"path": path, **extra},
    )


def derived_request(tool="report", role="analyst", **params):
    return ToolRequest(
        user="u", role=role, tool=tool, flags=[],
        target_host="", target_port=None, params=params,
    )


def test_file_inside_an_evidence_folder_is_allowed(env):
    engine, _, _ = env
    assert engine.evaluate(evidence_request("auth.log")).verdict == Verdict.ALLOW


def test_nested_file_and_folder_prefix_are_allowed(env):
    engine, _, _ = env
    assert engine.evaluate(evidence_request("sub/deep.log")).verdict == Verdict.ALLOW
    assert engine.evaluate(evidence_request("samples/demo.log")).verdict == Verdict.ALLOW
    # A bare name is also searched in the later folders.
    assert engine.evaluate(evidence_request("demo.log")).verdict == Verdict.ALLOW


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside/secret.txt",
        "sub/../../outside/secret.txt",
        "/etc/passwd",
        "..",
        ".hidden",
        "sub/.hidden",
        "a\\b",
        "bad\x00name",
        "",
        "   ",
        "sub//deep.log",
        "./auth.log",
        "x" * 300,
        "missing.log",
        "sub",  # a directory, not a file
    ],
)
def test_unsafe_or_missing_evidence_paths_are_denied(env, bad_path):
    engine, _, _ = env
    assert engine.evaluate(evidence_request(bad_path)).verdict == Verdict.DENY


def test_symlink_escaping_the_folder_is_denied(env):
    engine, evidence, outside = env
    os.symlink(outside / "secret.txt", evidence / "link.log")

    decision = engine.evaluate(evidence_request("link.log"))

    assert decision.verdict == Verdict.DENY
    assert "leaves" in decision.reason


def test_symlink_to_a_file_inside_the_folder_is_allowed(env):
    engine, evidence, _ = env
    os.symlink(evidence / "auth.log", evidence / "alias.log")

    assert engine.evaluate(evidence_request("alias.log")).verdict == Verdict.ALLOW


def test_oversized_evidence_file_is_denied(env):
    engine, evidence, _ = env
    (evidence / "big.log").write_text("x" * 2000)

    decision = engine.evaluate(evidence_request("big.log"))

    assert decision.verdict == Verdict.DENY
    assert "limit" in decision.reason


def test_non_string_path_is_denied(env):
    engine, _, _ = env
    for value in (None, 5, ["auth.log"], {"a": 1}):
        request = evidence_request("auth.log")
        request.params["path"] = value
        assert engine.evaluate(request).verdict == Verdict.DENY


def test_evidence_tool_requires_a_path(env):
    engine, _, _ = env
    request = ToolRequest("u", "analyst", "log_analyze", [], "", None, {})
    assert engine.evaluate(request).verdict == Verdict.DENY


def test_unknown_param_is_denied(env):
    engine, _, _ = env
    decision = engine.evaluate(evidence_request("auth.log", command="rm -rf /"))
    assert decision.verdict == Verdict.DENY
    assert "not allowed" in decision.reason


def test_year_param_is_validated(env):
    engine, _, _ = env
    assert engine.evaluate(evidence_request("auth.log", year=2026)).verdict == Verdict.ALLOW
    for bad in (1999, 2101, "2026", True):
        assert engine.evaluate(evidence_request("auth.log", year=bad)).verdict == Verdict.DENY


def test_viewer_cannot_run_analysis_tools(env):
    engine, _, _ = env
    assert engine.evaluate(evidence_request("auth.log", role="viewer")).verdict == Verdict.DENY


def test_flags_are_not_accepted_by_analysis_tools(env):
    engine, _, _ = env
    request = evidence_request("auth.log")
    request.flags = ["--anything"]

    decision = engine.evaluate(request)

    assert decision.verdict == Verdict.DENY
    assert "does not accept flags" in decision.reason


def test_network_tools_reject_params(env):
    engine, _, _ = env
    request = ToolRequest(
        "u", "analyst", "nmap", ["-sV"], "10.50.0.12", 8080, {"path": "auth.log"}
    )
    decision = engine.evaluate(request)
    assert decision.verdict == Verdict.DENY
    assert "not allowed" in decision.reason


def test_network_tool_still_needs_host_and_port(env):
    engine, _, _ = env
    request = ToolRequest("u", "analyst", "nmap", ["-sV"], "", None)
    assert engine.evaluate(request).verdict == Verdict.DENY


def test_derived_tool_with_valid_ids_is_allowed(env):
    engine, _, _ = env
    decision = engine.evaluate(derived_request("report", artifact_ids=[GOOD_ID], title="Weekly"))
    assert decision.verdict == Verdict.ALLOW


@pytest.mark.parametrize(
    "ids",
    [[], None, "a" * 32, ["../etc/passwd"], ["A" * 32], [GOOD_ID] * 11, [5], ["g" * 32], [GOOD_ID, "short"]],
)
def test_derived_tool_rejects_bad_artifact_ids(env, ids):
    engine, _, _ = env
    assert engine.evaluate(derived_request("report", artifact_ids=ids)).verdict == Verdict.DENY


def test_derived_tool_requires_artifact_ids(env):
    engine, _, _ = env
    assert engine.evaluate(derived_request("report")).verdict == Verdict.DENY


def test_title_and_compare_to_are_validated(env):
    engine, _, _ = env
    assert engine.evaluate(derived_request("report", artifact_ids=[GOOD_ID], title="x" * 121)).verdict == Verdict.DENY
    assert engine.evaluate(derived_request("report", artifact_ids=[GOOD_ID], title="bad\ntitle")).verdict == Verdict.DENY
    assert engine.evaluate(derived_request("vuln_assess", artifact_ids=[GOOD_ID], compare_to="nope")).verdict == Verdict.DENY
    assert engine.evaluate(derived_request("vuln_assess", artifact_ids=[GOOD_ID], compare_to=GOOD_ID)).verdict == Verdict.ALLOW


def test_applying_a_remediation_needs_a_lead_analyst_approval(env):
    engine, _, _ = env
    analyst = engine.evaluate(derived_request("remediation_apply", role="analyst", artifact_ids=[GOOD_ID]))
    lead = engine.evaluate(derived_request("remediation_apply", role="lead_analyst", artifact_ids=[GOOD_ID]))

    assert analyst.verdict == Verdict.DENY
    assert lead.verdict == Verdict.ALLOW_PENDING_APPROVAL


def test_settings_keys_and_disabled_tools_are_not_runnable(env):
    engine, _, _ = env
    for tool in ("deny_unlisted_tools", "yara", "sqlmap", "nikto", "scapy", "does_not_exist"):
        request = ToolRequest("u", "analyst", tool, [], "10.50.0.12", 8080)
        assert engine.evaluate(request).verdict == Verdict.DENY, tool


def test_check_target_scope_is_exposed_for_the_router(env):
    engine, _, _ = env
    assert engine.check_target_scope("10.50.0.12", 8080)[0] is True
    assert engine.check_target_scope("8.8.8.8", 80)[0] is False
    assert engine.check_target_scope("10.50.0.12", 22)[0] is False
