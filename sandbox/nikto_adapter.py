"""
nikto_adapter.py (sandbox side)

Runs INSIDE the toolrunner sandbox container. Invokes the real `nikto` web
scanner against the authorized target ONLY. The Tool Router calls this only
after the Policy Engine returned ALLOW; this script makes no authorization
decisions of its own.

Nikto checks for known-vulnerable software versions, dangerous files,
outdated server banners and common misconfigurations. It sends ordinary
HTTP requests (including a handful of standard vulnerability-detection
probes) to the target; it does not exploit anything or alter the target.

Arguments are passed as argv directly; no shell interpolation is used.
"""

import argparse
import subprocess

MAX_TUNING = "123456789abc"  # nikto's own tuning categories; nothing beyond this


def run_nikto(target: str, port: str, tuning: str | None) -> str:
    argv = ["nikto", "-h", target, "-p", port, "-ask", "no", "-nointeractive", "-Format", "txt"]
    if tuning:
        argv += ["-Tuning", tuning]
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False)
    except subprocess.TimeoutExpired:
        return "ERROR: nikto scan timed out after 180s"
    except FileNotFoundError:
        return "ERROR: nikto is not installed in this sandbox image"
    # Nikto returns non-zero on some benign conditions (e.g. no issues found
    # in older versions), so judge by whether we got a report at all.
    if not result.stdout.strip() and result.returncode != 0:
        return f"ERROR: nikto exited {result.returncode}\n{result.stderr}"
    return result.stdout


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--port", required=True)
    parser.add_argument("--tuning", default=None)
    args = parser.parse_args()
    tuning = "".join(c for c in (args.tuning or "") if c in MAX_TUNING) or None
    print(run_nikto(args.target, args.port, tuning), end="")


if __name__ == "__main__":
    main()
