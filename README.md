# Secure AI Cyber Assistant

**A policy-gated AI assistant for security tools.** The AI can *propose* an action, such as a network scan, but it can never run anything by itself. Every proposal passes a default-deny Policy Engine, risky actions wait for a human, and approved actions run only inside an isolated Docker sandbox.

> Status: working proof of concept. One tool (Nmap) runs end to end; the rest is on the [roadmap](#roadmap).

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

## Project structure

```
policy/        Policy Engine: policy.yaml (rules), JSON schema, evaluator
tool_router/   Gates every tool call, approval queue, sandbox attestation, output sanitizer
sandbox/       Docker sandbox: internal network, disposable target app, Nmap runner
api/           Local HTTP API and chat page (127.0.0.1 only)
ai/            Deterministic intent parser + optional OpenAI provider (proposals only)
audit/         Hash-chained JSONL audit logger
tests/         46 tests: policy, router, API, sanitizer, audit log, parser
```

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

## Roadmap

| Capability | Status |
|---|---|
| **Penetration testing:** scan authorized targets, discover open ports and service versions | Working (Nmap) |
| Penetration testing: explain findings and generate assessment reports | Planned: feed sanitized output back to the AI |
| **Vulnerability assessment:** match service versions to known CVEs, explain severity, suggest fixes | Planned |
| **Digital forensics:** analyze files and logs, build timelines (YARA is already defined in the policy) | Planned |
| **Threat detection and monitoring:** read-only access to SIEM alerts such as Wazuh | Planned |
| **Remediation:** suggest fixes first, execute approved changes later with rollback | Planned (needs a new design: the policy currently allows sandbox or staging only) |

Nikto, sqlmap, Scapy and YARA are defined in `policy.yaml`, but their adapters are not written yet. To add a tool: add it to the policy, write an adapter like `tool_router/adapters/nmap_adapter.py`, and register it in `ADAPTERS` in `tool_router/router.py`.

## Known gaps (by design at this stage)

- The audit log is tamper-evident, not immutable. Copy it to protected or write-once storage for real use.
- The approval queue is in memory; restarting the API loses pending approvals.
- Approver identity and token are demo values. The API also trusts the `user` and `role` sent by the client, so real authentication (JWT or mTLS) is required before any deployment beyond a local lab.
- Only the Nmap adapter exists.

## License and use

Lab and learning use only. Run it against systems you own or are explicitly authorized to test.
