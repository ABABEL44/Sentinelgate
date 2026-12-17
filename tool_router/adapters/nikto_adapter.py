"""Tool Router side of Nikto: runs sandbox/nikto_adapter.py inside the toolrunner container."""
from __future__ import annotations

import subprocess
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from policy.policy_engine import ToolRequest


def _tuning_flag(flags: list[str]) -> str | None:
    for flag in flags:
        if flag.startswith("-Tuning"):
            return flag.split("=", 1)[1] if "=" in flag else None
    return None


def execute(request: ToolRequest) -> str:
    argv = ["docker", "exec", "toolrunner", "python3", "/app/nikto_adapter.py",
            "--target", request.target_host, "--port", str(request.target_port)]
    tuning = _tuning_flag(request.flags)
    if tuning:
        argv += ["--tuning", tuning]
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=200)
    except subprocess.TimeoutExpired:
        return "ERROR: sandboxed nikto scan timed out"
    except FileNotFoundError:
        return "ERROR: docker not available on this host — is the sandbox running?"
    if result.returncode != 0:
        return f"ERROR: sandbox execution failed ({result.returncode})\n{result.stderr}"
    return result.stdout
