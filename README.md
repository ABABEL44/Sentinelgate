# Secure AI Cyber Assistant

**A policy-gated AI assistant for security tools.** The AI can *propose* an action, such as a network scan, but it can never run anything by itself. Every proposal passes a default-deny Policy Engine, risky actions wait for a human, and approved actions run only inside an isolated Docker sandbox.

> Status: working MVP. Nmap scanning, CVE matching, log forensics, file and alert triage, remediation planning and reports all run end to end behind the same policy gate. See [what it can do](#what-it-can-do) and the [honest limits](#known-gaps).

## Why this exists

Companies want AI assistants that can drive security tools, but an AI with unchecked tool access can scan targets it has no permission to touch, be steered by malicious text hidden in tool output, and leave no proof of what it did. This project is a reference design that answers each of those risks:

| Risk | Control in this project |
|---|---|
| AI scans something out of scope | Default-deny **scope** rules (hosts, ports, expiry date) in `policy/policy.yaml` |
| AI runs a dangerous option | Per-tool **flag allow/deny lists** and **risk tiers** |
| AI acts without a human | **High-risk tools wait for a `lead_analyst`** to approve; approvals expire after 10 minutes and are re-checked against policy before running |
| A bug lets a tool escape | Tools run only in a **Docker sandbox on an internal network** with no route out; the router **attests the sandbox** before every run and fails closed |
| Tool output carries hidden instructions | Output is **sanitized and size-capped** before it can reach an AI model |
| No accountability | Every decision is written to a **hash-chained audit log** that detects tampering |

## How a request flows

```
 user message
      |
      v
 AI provider / intent parser     proposes only: tool, target, port, flags
      |
      v
 Policy Engine                   scope, flags, role, risk tier   (default deny)
      |
 +----+---------------------+----------------------+
 |                          |                      |
DENY                 ALLOW_PENDING_APPROVAL       ALLOW
(stop, logged)        waits for a lead_analyst      |
                              |                     |
                              +----------+----------+
                                         v
                              Sandbox attestation (fail closed)
                                         v
                              Tool runs inside the Docker sandbox
                                         v
                              Output sanitized  ->  audit log
```

## What it can do

| Area | What works now | Tool |
|---|---|---|
| Penetration testing | Scan an authorized sandbox target for open ports and service versions (Nmap in Docker) | `nmap` |
| Vulnerability assessment | Match scan banners to a curated CVE list, rate severity, flag risky exposed services, and compare before/after to verify a fix | `vuln_assess` |
| Web checks | One safe GET inside the sandbox: missing security headers, version banners, cookie flags, directory listing, robots.txt | `web_check` |
| Web server scan (Nikto) | Runs the real `nikto` scanner against an authorized target: outdated server software, default/dangerous files, misconfigurations | `nikto` |
| Directory/content discovery | Checks a curated, built-in list of ~110 common sensitive paths (`.git/`, `.env`, admin panels, backups, cloud/config files, health/actuator endpoints, etc.) with plain GET requests, run with bounded concurrency and a scan-wide time budget — no fuzzing, no payloads | `dir_enum` |
| TLS/SSL check | Normal TLS handshake plus a legacy-protocol probe: certificate expiry/self-signed/hostname mismatch, and whether SSLv3/TLSv1/TLSv1.1 are still accepted | `tls_check` |
| Digital forensics | Analyze SSH `auth.log` and Keycloak JSON logs (brute force, success after failures, spraying, timeline, IOCs); static file triage (hashes, entropy, indicators, never executed); static packet-capture (`.pcap`) analysis (protocol breakdown, plaintext credentials, DNS queries, port-scan patterns — the file is only parsed, never replayed) | `log_analyze`, `file_triage`, `pcap_analyze` |
| Threat detection | Rank Wazuh `alerts.json` by level, custom lab rules and MITRE tags | `alert_triage` |
| Remediation | Fix plans with commands, rollback and verification steps; an approved plan is **exported as a script** that only prints commands until a human sets `DRY_RUN=0` | `remediation_plan`, `remediation_apply` |
| Reporting | Markdown + HTML report with a plain-language summary (optional AI), findings, evidence hashes, IOCs (defanged), timeline, audit status, limitations | `report` |

Try it in the chat page: `assess 10.50.0.12 port 8080`, `nikto scan 10.50.0.12 port 8080`, `scan directories on 10.50.0.12 port 8080`, `tls check 10.50.0.12 port 8080`, `analyze samples/auth.log`, `triage file samples/suspicious_demo.sh`, `triage alerts samples/alerts.json`, `analyze samples/sample_capture.pcap`.
Sample evidence lives in `sample_data/evidence/` (documentation IP ranges only). Put your own files in `evidence/` (git-ignored).

**What this project will not add:** every tool above is read-only reconnaissance or assessment — it observes and reports, it never attacks. This project does not include, and will not add, active exploitation tooling: no Metasploit-style exploit modules, no active SQL-injection (SQLMap-style), no credential brute-forcing (Hydra-style), no payload/shellcode generation, and no raw packet crafting. `sqlmap` and `scapy` tool entries exist in the policy file only to be explicitly **disabled** — a record of what is deliberately kept out, not a roadmap item.

Tool kinds in the policy: `network` (needs a scope entry), `evidence` (one file inside an approved evidence folder, no `..`, no symlink escapes, size cap), `derived` (works on saved results by id; the original scan target is re-checked against scope).

## Project structure

```
policy/        Policy Engine: policy.yaml (rules), JSON schema, evaluator
tool_router/   Router, approval queue, sandbox attestation, sanitizer, result store, native tools, workflows
analysis/      CVE matcher, log analyzer, file/alert triage, remediation planner, report builder
data/          Curated CVE seed (cve_seed.json)
sample_data/   Safe sample logs, alerts and a harmless "suspicious" script
sandbox/       Docker sandbox: internal network, disposable target app, Nmap runner
api/           Local HTTP API and chat page (127.0.0.1 only)
ai/            Deterministic intent parser + optional OpenAI provider (scan proposals only)
audit/         Hash-chained JSONL audit logger
tests/         ~160 tests: policy, router, API, analysis, workflows, audit, parser
```

CLI: `python -m tool_router.workflows assess 10.50.0.12 8080` (needs the sandbox) writes a report to `reports/`.

## Accounts and login

Until you create an account the API runs in **demo mode** (the client claims its own user and role; fine for a local lab only). Create accounts to turn real login on:

```bash
python -m api.auth add jane analyst
python -m api.auth add boss lead_analyst
```

Then the role comes from the account (scrypt-hashed passwords in `data/users.json`, git-ignored), sessions use an HttpOnly SameSite=Strict cookie, repeated wrong passwords are throttled, and nobody can approve their own high-risk request. Pending approvals are saved to `data/approvals.json` so a restart does not lose them.

Before any account exists, approving a high-risk action in demo mode needs a token — and this project ships **no default token**. Set one yourself before relying on demo-mode approvals:

```bash
export APPROVER_TOKEN_LEAD_ANALYST="pick-your-own-long-random-value"
```

If you don't set it, demo-mode approval simply isn't available (fails closed) until you create a real account with `python -m api.auth add`.

### HTTPS (optional)

Plain HTTP is fine for a local lab talking to `127.0.0.1`, but anything reachable over a real network should run behind TLS. Set both env vars to a certificate and private key before starting the server and it wraps the listening socket in TLS automatically; the session cookie also gets the `Secure` flag the moment TLS is actually active, never before:

```bash
# a self-signed cert is enough for local/lab use
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365 -subj "/CN=localhost"
export TLS_CERT_FILE="$(pwd)/cert.pem"
export TLS_KEY_FILE="$(pwd)/key.pem"
python -m api.server
```

If the cert/key can't be loaded (missing file, bad format), the server logs why and falls back to plain HTTP rather than refusing to start — check the startup line (`https://` vs `http://`) to see which one actually happened. Setting only one of the two env vars is treated the same way (falls back, with a message).

### MFA (optional, per account)

Once an account exists, you can require a 6-digit authenticator-app code (TOTP, RFC 6238 — Google Authenticator, Authy, etc. all work; implemented with the standard library only, no new dependency) on top of its password:

```bash
python -m api.auth mfa-enable jane     # prints a QR-code URI and the secret, then asks you to confirm a code
python -m api.auth mfa-disable jane    # turns it back off
```

`mfa-enable` won't actually turn MFA on until you type back a correct code from your app, so a typo'd secret can't lock the account out. Once enabled, `/login` asks for `totp` alongside `username`/`password`; a missing or wrong code is rejected the same way a wrong password is (including the same throttling), so the code can't be brute-forced either.

## Scanning your own LAN (optional)

By default the scanner container has no route out, so only the sandbox range `10.50.0.0/24` can be scanned. To scan a machine you own on your home or lab network:

1. Add it to `scope: targets:` in `policy/policy.yaml` (there is a commented example).
2. Start the sandbox with the LAN override and tell the router it is intentional:
   ```bash
   cd sandbox
   docker compose -f docker-compose.sandbox.yml -f docker-compose.lan.yml up -d --build
   export SANDBOX_LAN_MODE=1
   ```

The attestation check enforces this both ways: with the override but without `SANDBOX_LAN_MODE=1` (or the reverse), every tool run is refused. LAN mode also gives the scanner container internet access, so the policy scope is then the only limit. Go back to full isolation by starting without the override and unsetting the variable.

## More data and tools

- **Bigger CVE database:** `python scripts/import_nvd.py nvd_page.json` (or `--fetch` with internet) writes `data/cve_nvd.json`, which the matcher adds to the curated seed.
- **Wazuh alerts:** `./scripts/sync_wazuh_alerts.sh <wazuh-container>` copies recent alerts into `evidence/`; then ask `triage alerts wazuh-alerts.json`.
- **AI summary (off by default):** set `OPENAI_API_KEY` and `AI_SUMMARY=1`. The model only sees a short, IP-masked list of finding titles, and the report marks its text as AI-written.

## Quick start

Requirements: Python 3.11+ and, for the sandbox, Docker with Docker Compose.

```bash
pip install -r requirements.txt pytest
python -m pytest -q            # runs without Docker
```

Run the real sandbox:

```bash
cd sandbox
docker compose -f docker-compose.sandbox.yml up -d --build
cd ..
python tool_router/router.py   # proposes an Nmap scan of the sandboxed target
```

You should see the Policy Engine's `allow` decision followed by real Nmap output from inside the sandbox. Tear it down with `docker compose -f sandbox/docker-compose.sandbox.yml down`.

Optional chat interface:

```bash
python api/server.py           # http://127.0.0.1:8081
```

Without a key it uses a safe deterministic parser. To use an OpenAI model instead, set `OPENAI_API_KEY` (and optionally `OPENAI_MODEL`) in the server environment. The key never reaches the browser, and the model can only propose; the policy still decides.

## Tested security behavior

- A request never reaches Nmap without an explicit `ALLOW` from the Policy Engine.
- Denied requests (wrong scope, wrong role, forbidden flag) never touch the adapter.
- High-tier requests sit in the approval queue until a `lead_analyst` approves them with a token; other roles are refused.
- The audit chain stays valid when many requests are logged at once, and tampering is detected.
- The API is local only, accepts JSON only (blocks cross-site form posts) and rejects foreign `Host` headers (blocks DNS rebinding).
- Tool output with prompt-injection phrases is filtered before it can reach a model.
- The toolrunner sandbox container runs as a dedicated non-root user with every Linux capability dropped except the two `nmap -sS` genuinely needs (granted narrowly via a file capability on the `nmap` binary itself, not by running as root), `no-new-privileges` set, and memory/process limits applied.
- Demo-mode approval has no working token until you set one yourself (`APPROVER_TOKEN_LEAD_ANALYST`) — there is no default baked into the source.

## Roadmap

- sqlmap and Scapy are disabled in `policy.yaml` on purpose — see "What this project will not add" above. YARA is disabled for a different reason: no adapter exists yet, not a safety line — it's a candidate for a future file-scanning tool.
- Live Wazuh API connection (today: copy alerts with the sync script)
- Per-tool scoped approvals and a second approver for critical actions
- Enable branch protection on `main` (required reviews + required CI checks) once this has collaborators beyond a single maintainer

## Known gaps (by design at this stage)

- The audit log is tamper-evident, not immutable. Copy it to protected or write-once storage for real use.
- Login is for a single local server (in-memory sessions). HTTPS and per-account TOTP MFA are both supported now but off by default (see "Accounts and login" above) — enable them for anything beyond a local lab. There is still no real identity provider (SSO/OIDC); accounts are local scrypt-hashed passwords only.
- Nmap, Nikto, directory/content discovery and the TLS/SSL check are the sandbox adapters that exist; other analysis tools run in-process on files the policy approved.
- Nikto and directory/content discovery send many requests to the target and are noticeably noisier and slower than the other tools — expect them to take longer and to be easy for the target to notice/log.
- Directory/content discovery uses a curated, built-in list of ~110 common sensitive paths; it is not configurable (no external or custom wordlist yet) and will miss anything outside that list. It is a quick triage check, not a substitute for a full wordlist-based scan.
- The TLS legacy-protocol probe can under-report: if the local OpenSSL build has a protocol (e.g. SSLv3) compiled out entirely, the probe cannot test for it and will not flag the server as accepting it even if the server actually does.
- Packet-capture analysis supports the classic libpcap format (what tcpdump/Wireshark write by default), not the newer pcapng format — convert with `tshark -F pcap` first if needed. It only inspects IPv4/TCP/UDP/ARP headers and a handful of plaintext protocols (FTP/Telnet/HTTP/SMTP/POP3/IMAP/DNS); it does not decrypt or inspect encrypted traffic (TLS, SSH, etc.), and "no suspicious patterns found" does not mean the capture is clean — only that nothing matched the current ruleset.
- CVE matching uses version banners and a small curated list. Distributions back-port fixes, so every match needs confirmation.
- File triage is static and heuristic: "no indicators found" does not prove a file is safe.
- `remediation_apply` never changes a host; it exports a reviewed script for a human to run.
- `import_nvd.py --fetch` was not tested against the live NVD API (blocked in my build environment); file import is tested with a fixture.
- Verified by automated tests and GitHub Actions (including the real Docker sandbox). Not yet tested against real production logs.

## License and use

Lab and learning use only. Run it against systems you own or are explicitly authorized to test.
