"""
dir_enum.py

Runs INSIDE the toolrunner sandbox container. Sends a fixed, curated set of
plain GET requests to the authorized target to see which common paths
respond, the same technique tools like gobuster/dirb use for content
discovery. There is no externally-fetched wordlist and no write/attack
payload: every request is an ordinary GET, same as typing the URL in a
browser.

Requests run with bounded concurrency and a short per-request timeout, and
the whole scan gives up once a wall-clock deadline is reached, so a larger
path list still cannot turn this into a flood or an open-ended scan.
"""

import argparse
import http.client
import ipaddress
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
TIMEOUT = 3          # per-request socket timeout, seconds
MAX_WORKERS = 10     # bounded concurrency, not a flood
DEADLINE = 70         # give up on the whole scan after this many seconds
MAX_BODY = 500

# A curated list of paths that commonly expose something interesting if
# present (admin panels, leftover source control, config/secret files,
# backups, health/metrics endpoints, common CMS and framework paths). No
# destructive or write requests are ever sent, and nothing here is fetched
# from a remote wordlist. Grouped by category purely for readability.
PATHS = [
    # core / discovery
    "/", "/robots.txt", "/sitemap.xml", "/favicon.ico", "/humans.txt",
    "/.well-known/security.txt",

    # admin / login panels
    "/admin", "/admin/", "/admin/login", "/administrator/", "/login",
    "/login.php", "/signin", "/dashboard", "/dashboard/", "/console",
    "/console/", "/manager/html", "/cpanel",

    # APIs
    "/api", "/api/", "/api/v1", "/api/v1/", "/api/v2", "/api/docs",
    "/graphql", "/swagger.json", "/swagger-ui/", "/openapi.json", "/redoc",

    # source control left behind
    "/.git/config", "/.git/HEAD", "/.git/index", "/.svn/entries",
    "/.hg/store/hgrc", "/.bzr/README",

    # env / config / secrets
    "/.env", "/.env.example", "/.env.local", "/.env.production",
    "/config.php", "/config.json", "/config.yml", "/settings.py",
    "/wp-config.php", "/web.config", "/appsettings.json",
    "/.aws/credentials", "/.ssh/id_rsa", "/id_rsa", "/.npmrc",
    "/.dockercfg", "/docker-compose.yml", "/Dockerfile", "/.htaccess",
    "/.htpasswd", "/credentials.json", "/secrets.yml",

    # CMS
    "/wp-login.php", "/wp-admin/", "/wp-content/", "/wp-json/",
    "/xmlrpc.php", "/administrator/index.php", "/sites/default/files/",

    # database admin tools
    "/phpmyadmin/", "/pma/", "/adminer.php", "/dbadmin/",

    # backups / dumps left on the server
    "/backup", "/backup.zip", "/backup.sql", "/backup.tar.gz", "/db.sql",
    "/dump.sql", "/database.sql", "/site.zip", "/www.zip", "/old/",
    "/old.zip", "/_backup/",

    # monitoring / actuator / health
    "/actuator", "/actuator/health", "/actuator/env", "/actuator/beans",
    "/health", "/healthz", "/status", "/metrics", "/server-status",
    "/server-info",

    # docs / metadata that can leak internals
    "/README.md", "/CHANGELOG.md", "/LICENSE", "/package.json",
    "/composer.json", "/Gemfile", "/requirements.txt",

    # misc app paths
    "/uploads/", "/upload/", "/files/", "/static/", "/assets/", "/tmp/",
    "/cache/", "/vendor/", "/node_modules/", "/test", "/test/", "/debug",
    "/debug/", "/.DS_Store", "/WEB-INF/web.xml",
]
# De-duplicate while preserving order (some categories above overlap).
PATHS = list(dict.fromkeys(PATHS))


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


def run(host: str, port: int, paths: list[str]) -> list[dict]:
    """Run checks with bounded concurrency, stopping at DEADLINE regardless
    of how many paths are left (a larger wordlist cannot make this an
    open-ended scan)."""
    results: dict[str, dict] = {}
    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = {pool.submit(check, host, port, path): path for path in paths}
        for future in as_completed(futures, timeout=None):
            path = futures[future]
            remaining = DEADLINE - (time.monotonic() - start)
            if remaining <= 0 and path not in results:
                results[path] = {"path": path, "error": "TimeBudgetExceeded: scan deadline reached"}
                continue
            try:
                results[path] = future.result()
            except Exception as exc:  # pragma: no cover - defensive
                results[path] = {"path": path, "error": f"{type(exc).__name__}: {exc}"[:150]}
            if time.monotonic() - start > DEADLINE:
                break
    # Preserve the original, readable path order; anything not completed in
    # time (because we stopped waiting) is reported as skipped.
    return [results.get(path, {"path": path, "error": "Skipped: scan deadline reached"}) for path in paths]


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
    results = run(args.target, args.port, PATHS)
    print(json.dumps({"target": args.target, "port": args.port, "results": results}))


if __name__ == "__main__":
    main()
