"""
gobuster_adapter.py (sandbox side)

Runs INSIDE the toolrunner sandbox container. Invokes the real `gobuster`
binary (directory/content-discovery mode, "gobuster dir") against the
authorized target ONLY. The Tool Router calls this only after the Policy
Engine returned ALLOW; this script makes no authorization decisions of its
own.

The wordlist is fixed to this project's own curated, built-in list
(wordlists/common.txt, the same ~110 paths sandbox/dir_enum.py uses) and is
never a caller-supplied path or URL — there is no way to point gobuster at
an arbitrary wordlist through this adapter. Every request gobuster sends is
an ordinary GET, same as typing the URL in a browser; nothing here writes,
brute-forces credentials, or alters the target.

Arguments are passed as argv directly; no shell interpolation is used.
"""

import argparse
import subprocess

WORDLIST = "/app/wordlists/common.txt"
THREADS = "10"     # bounded concurrency, matching dir_enum.py's own MAX_WORKERS
TIMEOUT = 70        # scan-wide deadline, matching dir_enum.py's own DEADLINE


def run_gobuster(target: str, port: str) -> str:
    url = f"http://{target}:{port}"
    argv = ["gobuster", "dir", "-u", url, "-w", WORDLIST, "-t", THREADS,
            "--no-color", "--no-progress", "-q", "--timeout", "3s"]
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return f"ERROR: gobuster scan timed out after {TIMEOUT}s"
    except FileNotFoundError:
        return "ERROR: gobuster is not installed in this sandbox image"
    # gobuster returns non-zero on some benign conditions (e.g. the target
    # closing a connection partway through), so judge by whether we got a
    # report at all, same as the nikto adapter does.
    if not result.stdout.strip() and result.returncode != 0:
        return f"ERROR: gobuster exited {result.returncode}\n{result.stderr}"
    return result.stdout


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--port", required=True)
    args = parser.parse_args()
    print(run_gobuster(args.target, args.port), end="")


if __name__ == "__main__":
    main()
