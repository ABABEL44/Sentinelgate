# SentinelGate — security controls summary

A one-page map from what this project actually does to the control language
a security or risk reviewer (at a bank, or any regulated organization) will
recognize. This is a self-assessment, written by the project's author, not
an external audit or a certification — no claim of "compliant" is made
anywhere here. It exists so a reviewer can see in one pass which recognized
control objectives this project's design choices satisfy, and go read the
actual code for any of them.

Framework references are to **NIST Cybersecurity Framework (CSF) 2.0** and
**ISO/IEC 27001:2022 Annex A**, since those are the two most widely
recognized by name. The mapping is informative, not a conformance claim —
"maps to" means "addresses the same objective as," not "has been assessed
against."

| Capability (what the project does) | Control objective | NIST CSF 2.0 | ISO/IEC 27001:2022 Annex A | Where in the repo |
|---|---|---|---|---|
| Default-deny Policy Engine: every tool call is evaluated against an explicit allowlist (host, port, flags, params) before anything runs | Least privilege, deny-by-default access control | PR.AA-05 | A.5.15, A.8.2 | `policy/policy_engine.py`, `policy/policy.yaml` |
| Scan scope requires an explicit expiry date per target; expired scope is silently excluded | Authorization management, prevents scope creep / stale access | ID.AM-01, PR.AA-01 | A.5.9, A.8.9 | `policy_engine.py: _check_scope` |
| High-risk actions (e.g. exporting a remediation script) require a *different* person than the requester to approve, and approvals expire if unused | Segregation of duties (maker-checker) | PR.AA-05, GV.PO-01 | A.5.3 | `tool_router/router.py: approve_request` |
| Every decision (allowed, denied, approved, denied-approval, executed) is written to an append-only, hash-chained log | Logging, audit trail, tamper evidence / non-repudiation | PR.PS-04, DE.CM-01 | A.8.15, A.8.16 | `audit/audit_log.py` |
| Scanning/exploitation tools run only inside an isolated Docker network with no outbound route, as a non-root user with every Linux capability dropped except the two `nmap -sS` needs, a read-only root filesystem, and bounded memory/PIDs | Network segmentation, least privilege for processes | PR.IR-01, PR.AA-05 | A.8.20, A.8.22 | `sandbox/`, `tool_router/attestation.py` |
| Router verifies it is really talking to the sandbox *and* that the container's runtime hardening (non-root, read-only rootfs, dropped capabilities, no-new-privileges, PID limit) is actually in effect before every tool run, and fails closed if either check fails | Secure configuration, integrity verification | PR.PS-01 | A.8.9 | `tool_router/attestation.py` |
| Passwords are scrypt-hashed (never stored in plain text); optional per-account TOTP (RFC 6238) multi-factor authentication | Secure authentication | PR.AA-01, PR.AA-02 | A.8.5 | `api/auth.py`, `api/totp.py` |
| Optional TLS termination (or documented nginx+certbot reverse proxy) for data in transit | Cryptographic protection of data in transit | PR.DS-02 | A.8.24 | `api/server.py`, `deploy/nginx/` |
| No secrets or default tokens ship in source; every credential comes from an environment variable and the system fails closed if one is missing | Secrets management, secure configuration | PR.PS-01 | A.8.9 | `api/server.py: _load_approver_tokens` |
| A proposed fix is only ever **exported** as a script for a human to read and run themselves — the assistant never executes a change on a real system | Change management, safe automation boundary | PR.PS-01 | A.8.32 | `tool_router/native.py` (`remediation_apply`) |
| Tool output is sanitized and size-capped before it can reach the AI model, so a scan result can't smuggle instructions back into the assistant | Input validation / secure architecture against prompt injection | PR.PS-01 | A.8.26 | `tool_router/sanitizer.py` |
| Optional per-organization isolation (separate scope, evidence, findings and audit log per tenant) when one install serves more than one organization | Data segregation between customers/tenants | PR.AA-05 | A.5.14, A.8.22 | `api/tenancy.py` |
| Automated test suite (263 tests) and CI (every GitHub Action pinned to an immutable commit SHA) gate every change via pull request before merge | Secure development lifecycle | PR.PS-06 | A.8.25, A.8.28 | `.github/workflows/`, `tests/` |
| Declared Python dependencies are audited for known vulnerabilities on every CI run; Dependabot opens weekly update pull requests for both Python packages and GitHub Actions | Technical vulnerability management | ID.RA-01 | A.8.8 | `.github/workflows/ci.yml`, `.github/dependabot.yml` |

## How to read this table

- **Capability** is a real, working behavior in the code today — not a plan. The "Known gaps" section of the main [README](../README.md#known-gaps-by-design-at-this-stage) lists what is *not* yet done, honestly, so this table is not the whole picture by itself.
- **Control objective** is written in plain language a non-technical reviewer can match against their own checklist.
- The **NIST CSF** and **ISO 27001** columns are the specific clause/subcategory IDs, so a reviewer who already uses one of those frameworks can cross-reference quickly instead of re-deriving the mapping themselves.
- **Where in the repo** links the claim to the actual code, so nothing here has to be taken on trust.

This document is maintained by the project's author as part of its public GitHub history (commits, pull requests, and CI runs are all public) — that history is itself evidence of how the project was actually built, which is usually more convincing than any summary document on its own.
