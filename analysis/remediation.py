"""Turn findings into a reviewable fix plan.

Every command is built from VALIDATED data only (an IP parsed by `ipaddress`,
a username matching a strict pattern, a port number, or a package from a fixed
list). Free text from a log or scan never ends up inside a command.

This module only PRODUCES text. Nothing here runs a command.
"""

from __future__ import annotations

import shlex
from typing import Any

from analysis.common import is_safe_username, is_valid_ip

# Product key -> Debian/Ubuntu package. Anything else gets advice, not a command.
PACKAGES = {
    "openssh": "openssh-server",
    "apache_http_server": "apache2",
    "vsftpd": "vsftpd",
    "proftpd": "proftpd-basic",
    "samba": "samba",
    "exim": "exim4",
    "nginx": "nginx",
    "openssl": "openssl",
    "tomcat": "tomcat9",
}
SERVICE_PORTS = {"telnet", "ftp", "tftp", "rsh", "vnc", "smb", "rdp", "mysql", "postgresql", "mongodb", "redis", "mssql"}


def _port_ok(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def _action(action_id: str, title: str, finding_ids: list[str], risk: str, why: str,
            commands: list[str], rollback: list[str], verify: str, manual: list[str] | None = None) -> dict[str, Any]:
    return {
        "id": action_id, "title": title, "findings": finding_ids, "risk": risk, "why": why,
        "commands": commands, "rollback": rollback, "verify": verify, "manual_steps": manual or [],
    }


def plan_for_finding(finding: dict[str, Any], n: int) -> dict[str, Any] | None:
    hint = finding.get("remediation") or {}
    kind = hint.get("kind")
    fid = [finding.get("id", "?")]
    aid = f"R-{n:03d}"

    if kind == "upgrade_package":
        package = PACKAGES.get(hint.get("product", ""))
        if not package:
            return _action(aid, f"Update {hint.get('product', 'the affected software')}", fid, "medium",
                           finding.get("recommendation", ""), [], [], "Re-scan and confirm the finding is gone.",
                           ["Update the software with your distribution's package manager or the vendor's fixed release."])
        return _action(
            aid, f"Update {package} (fixed in {str(hint.get('fixed_in', ''))[:60]})", fid, "medium",
            finding.get("detail", ""),
            ["sudo apt-get update", f"sudo apt-get install --only-upgrade -y {package}"],
            [f"apt-cache policy {package}   # note the old version first, then: sudo apt-get install {package}=<old-version>"],
            f"Run the same Nmap scan again and confirm {hint.get('cve', 'the CVE')} is no longer matched.",
            ["Confirm with the package changelog: distributions often back-port fixes without changing the banner."],
        )

    if kind == "restrict_service":
        port, proto = hint.get("port"), hint.get("protocol")
        service = hint.get("service")
        if not _port_ok(port) or proto not in ("tcp", "udp") or service not in SERVICE_PORTS:
            return None
        return _action(
            aid, f"Restrict {service} on {port}/{proto}", fid, "high",
            "This service should not be reachable from untrusted networks.",
            [f"sudo ufw deny {port}/{proto}"],
            [f"sudo ufw delete deny {port}/{proto}"],
            f"Scan {port}/{proto} again; it should show closed or filtered.",
            ["If the service is needed, allow only specific trusted addresses instead of denying everyone."],
        )

    if kind == "block_source":
        ip = hint.get("ip", "")
        if not is_valid_ip(ip):
            return None
        return _action(
            aid, f"Block {ip}", fid, "medium", "This address attacked the login service.",
            [f"sudo ufw deny from {ip}"], [f"sudo ufw delete deny from {ip}"],
            f"Check the log: no new events from {ip} after the block.",
            ["Blocking helps against this address only; add rate limiting or MFA so a new address cannot repeat it."],
        )

    if kind == "investigate_compromise":
        user, ip = hint.get("user", ""), hint.get("ip", "")
        manual = ["Review what the account did after the login (shell history, new files, new users, cron jobs).",
                  "Reset the credentials from a trusted machine and invalidate active sessions."]
        commands: list[str] = []
        rollback: list[str] = []
        if is_safe_username(user):
            commands.append(f"sudo passwd -l {user}")
            rollback.append(f"sudo passwd -u {user}")
        if is_valid_ip(ip):
            commands.append(f"sudo ufw deny from {ip}")
            rollback.append(f"sudo ufw delete deny from {ip}")
        return _action(aid, "Contain a possible account compromise", fid, "high",
                       finding.get("detail", ""), commands, rollback,
                       "Confirm the account is locked and review the audit trail. Locking an account may interrupt its owner.", manual)

    if kind == "disable_root_login":
        return _action(
            aid, "Disable direct root login over SSH", fid, "medium",
            "Root is the most attacked account name.",
            ["sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak",
             "sudo sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config",
             "sudo sshd -t && sudo systemctl reload ssh"],
            ["sudo cp /etc/ssh/sshd_config.bak /etc/ssh/sshd_config", "sudo systemctl reload ssh"],
            "Try `ssh root@host`; it must be refused.",
            ["Make sure you can log in as another account with sudo BEFORE reloading SSH."],
        )

    if kind in ("add_security_header", "hide_server_banner", "harden_cookies", "disable_directory_listing"):
        header = hint.get("header", "")
        values = {"content-security-policy": "default-src 'self'", "x-frame-options": "DENY",
                  "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"}
        manual = {
            "add_security_header": [f"Add the response header '{header}: {values.get(header, '<value>')}' in your web server or app.",
                                    "nginx: add_header NAME VALUE always;   Flask: set it in an after_request function."],
            "hide_server_banner": ["nginx: server_tokens off;   Apache: ServerTokens Prod and ServerSignature Off."],
            "harden_cookies": ["Set HttpOnly and SameSite=Lax (or Strict) on session cookies; add Secure once HTTPS is used."],
            "disable_directory_listing": ["nginx: autoindex off;   Apache: Options -Indexes."],
        }[kind]
        if kind == "add_security_header" and header not in values:
            return None
        return _action(aid, f"Web hardening: {finding.get('title', '')[:80]}", fid, "low",
                       finding.get("detail", ""), [], [],
                       "Run the web check again and confirm this finding is gone.", manual)

    if kind == "disable_legacy_tls":
        protocol = hint.get("protocol", "")
        return _action(aid, f"Disable {protocol}", fid, "medium",
                       finding.get("detail", ""), [], [],
                       "Run the TLS check again; the protocol should no longer be accepted.",
                       [f"nginx: ssl_protocols TLSv1.2 TLSv1.3;   Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3",
                        f"Then restart/reload the web server and confirm {protocol} is refused."])

    if kind == "enable_bruteforce_protection":
        return _action(
            aid, "Add brute-force protection", fid, "medium", finding.get("detail", ""), [], [],
            "Repeat the failed-login test; the account or address should be locked out.",
            ["Keycloak: Realm settings > Security defenses > Brute force detection > enable.",
             "SSH: install fail2ban (`sudo apt-get install -y fail2ban`) and enable the sshd jail."],
        )
    return None


def build_plan(findings: list[dict[str, Any]]) -> dict[str, Any]:
    actions: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    for finding in findings:
        action = plan_for_finding(finding, len(actions) + 1)
        if not action:
            continue
        # Same commands = same fix: merge instead of listing it twice.
        key = tuple(action["commands"]) or (action["title"],)
        if key in seen:
            for existing in actions:
                if (tuple(existing["commands"]) or (existing["title"],)) == key:
                    existing["findings"] = sorted(set(existing["findings"] + action["findings"]))
            continue
        seen.add(key)
        actions.append(action)
    order = {"high": 0, "medium": 1, "low": 2}
    actions.sort(key=lambda a: (order.get(a["risk"], 3), a["id"]))
    for i, action in enumerate(actions, start=1):
        action["id"] = f"R-{i:03d}"
    return {
        "actions": actions,
        "unplanned": [f.get("id", "?") for f in findings
                      if not any(f.get("id") in a["findings"] for a in actions)],
        "warning": "Review every command. Test on a non-production machine first.",
    }


def render_script(plan: dict[str, Any], *, approved_by: str, approval_id: str) -> str:
    """A shell script that does NOTHING unless DRY_RUN=0 is set deliberately."""
    clean = "".join(c for c in approved_by if c.isalnum() or c in "_.-")[:40]
    clean_id = "".join(c for c in approval_id if c.isalnum() or c in "-_")[:64]
    lines = [
        "#!/usr/bin/env bash",
        "# Generated by Secure AI Cyber Assistant. NOT executed by the assistant.",
        f"# Approved by: {clean}   request: {clean_id}",
        "# Read every line first. Test on a non-production machine.",
        "set -euo pipefail",
        'DRY_RUN="${DRY_RUN:-1}"   # 1 = only print. Run with DRY_RUN=0 to apply.',
        'run() { if [ "$DRY_RUN" = "1" ]; then echo "[dry-run] $*"; else echo "[run] $*"; eval "$*"; fi; }',
        "",
    ]
    for action in plan["actions"]:
        if not action["commands"]:
            continue
        lines.append(f"# {action['id']} ({action['risk']} risk): {action['title'].replace(chr(10), ' ')}")
        for command in action["commands"]:
            lines.append(f"run {shlex.quote(command)}")
        lines.append("# rollback:")
        lines += [f"#   {c}" for c in action["rollback"]]
        lines.append("")
    return "\n".join(lines) + "\n"
