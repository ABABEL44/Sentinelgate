"""
web_check.py

Runs INSIDE the toolrunner sandbox container (python:3.11-slim, no extra
packages). The Tool Router calls it only after the Policy Engine said ALLOW.

It sends ONE plain GET request (plus one for /robots.txt) to the target and
prints what it saw as JSON. It does not follow redirects, send credentials,
or try any attack payloads. Judging the result happens outside the sandbox.
"""

import argparse
import http.client
import ipaddress
import json
import re

MAX_BODY = 200_000
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def fetch(host: str, port: int, path: str) -> dict:
    conn = http.client.HTTPConnection(host, port, timeout=10)  # never follows redirects
    try:
        conn.request("GET", path, headers={"User-Agent": "secure-ai-cyber-assistant/web_check", "Connection": "close"})
        response = conn.getresponse()
        body = response.read(MAX_BODY)
        return {
            "status": response.status,
            "headers": [[k, v[:300]] for k, v in response.getheaders()][:60],
            "body_sample": body[:2000].decode("utf-8", errors="replace"),
            "body_bytes": len(body),
        }
    except Exception as exc:  # network errors are results, not crashes
        return {"error": f"{type(exc).__name__}: {exc}"[:300]}
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--port", required=True, type=int)
    args = parser.parse_args()
    if not HOST_RE.match(args.target):
        raise SystemExit("invalid target")
    try:
        ipaddress.ip_address(args.target)
    except ValueError:
        pass  # a hostname is fine; the Policy Engine already checked scope
    result = {"target": args.target, "port": args.port, "root": fetch(args.target, args.port, "/"),
              "robots": fetch(args.target, args.port, "/robots.txt")}
    print(json.dumps(result))


if __name__ == "__main__":
    main()
