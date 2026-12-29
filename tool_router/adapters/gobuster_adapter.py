"""Tool Router side of gobuster: runs sandbox/gobuster_adapter.py inside the toolrunner container."""
from __future__ import annotations

import subprocess
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from policy.policy_engine import ToolRequest


def execute(request: ToolRequest) -> str:
    argv = ["docker", "exec", "toolrunner", "python3", "/app/gobuster_adapter.py",
            "--target", request.target_host, "--port", str(request.target_port)]
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired:
        return "ERROR: sandboxed gobuster scan timed out"
    except FileNotFoundError:
        return "ERROR: docker not available on this host — is the sandbox running?"
    if result.returncode != 0:
        return f"ERROR: sandbox execution failed ({result.returncode})\n{result.stderr}"
    return result.stdout
