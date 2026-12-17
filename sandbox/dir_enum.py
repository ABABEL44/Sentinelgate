"""
dir_enum.py

Runs INSIDE the toolrunner sandbox container. Sends a small, fixed set of
plain GET requests to the authorized target to see which common paths
respond, the same technique tools like gobuster/dirb use for content
discovery. There is no external wordlist and no write/attack payload: every
request is an ordinary GET, same as typing the URL in a browser.

Requests are capped (COUNT, TIMEOUT) so this cannot be turned into a flood.
"""

import argparse
import http.client
import ipaddress
import json
import re

HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
TIMEOUT = 4
MAX_BODY = 500

# A short, well-known list of paths that commonly expose something
# interesting if present. No destructive or write requests are ever sent.
PATHS = [
    "/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/admin", "/admin/", "/login", "/dashboard", "/api", "/api/", "/api/v1",
    "/.git/config", "/.git/HEAD", "/.env", "/.env.example", "/config.php",
    "/wp-login.php", "/wp-admin/", "/phpmyadmin/", "/server-status",
    "/backup", "/backup.zip", "/backup.sql", "/.htaccess", "/.htpasswd",
    "/README.md", "/CHANGELOG.md", "/swagger.json", "/swagger-ui/",
    "/actuator/health", "/debug", "/test", "/uploads/", "/console",
]


def check(host: str, port: int, path: str) -> dict:
    conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    try:
        conn.request("GET", path, headers={"User-Agent": "secure-ai-cyber-assistant/dir_enum", "Connection": "close"})
        response = conn.getresponse()
        body = response.read(MAX_BODY)
        return {"path": path, "status": response.status,
                "content_type": response.getheader("Content-Type", "")[:80],
                "length": response.getheader("Content-Length", str(len(body)))}
    except Exception as exc:
        return {"path": path, "error": f"{type(exc).__name__}: {exc}"[:150]}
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
    results = [check(args.target, args.port, path) for path in PATHS]
    print(json.dumps({"target": args.target, "port": args.port, "results": results}))


if __name__ == "__main__":
    main()
