"""Find sign-in attacks in SSH (auth.log) and Keycloak JSON logs.

The detection rules deliberately mirror the Wazuh rules in the companion lab
(100100-100103): five failed logins inside two minutes is a brute-force
attempt, and a successful login within five minutes of one is a possible
account compromise.

Pure Python: the file is only ever read as text. Nothing in it is executed.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from analysis.common import clip, make_finding, number_findings

BRUTE_FORCE_FAILURES = 5
BRUTE_FORCE_WINDOW = timedelta(seconds=120)
COMPROMISE_WINDOW = timedelta(seconds=300)
SPRAY_USERNAMES = 5
MAX_LINES = 200_000
MAX_TIMELINE = 150

_SYSLOG = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[^\s\[:]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_SYSLOG_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s\[:]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_FAILED = re.compile(
    r"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)
_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
_ACCEPTED = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")
_MAXTRIES = re.compile(
    r"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)
_SUDO = re.compile(r"^\s*(?P<user>\S+)\s*:.*?USER=(?P<runas>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$")
_KV = re.compile(r'(\w+)=(?:"([^"]*)"|([^\s,"]+))')


def _clean_ip(value: str) -> str:
    value = value.strip("[]")
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        return "unknown"


def _naive_utc(moment: datetime) -> datetime:
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc).replace(tzinfo=None)
    return moment


def _syslog_time(text: str, year: int, now: datetime) -> datetime | None:
    try:
        moment = datetime.strptime(f"{year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    return moment


def _parse_syslog(lines: list[str], year: int | None, now: datetime) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for number, line in enumerate(lines, start=1):
        match = _SYSLOG_ISO.match(line)
        moment = None
        if match:
            try:
                moment = _naive_utc(datetime.fromisoformat(match["ts"].replace("Z", "+00:00")))
            except ValueError:
                continue
        else:
            match = _SYSLOG.match(line)
            if not match:
                continue
            guess = year if year is not None else now.year
            moment = _syslog_time(match["ts"], guess, now)
            if moment is None:
                continue
            if year is None and moment > now + timedelta(days=1):
                moment = _syslog_time(match["ts"], guess - 1, now)  # a log from last year
                if moment is None:
                    continue

        proc, message = match["proc"], match["msg"]
        event: dict[str, Any] | None = None

        if proc.startswith("sshd"):
            if m := _FAILED.search(message):
                event = {"kind": "failed", "user": m["user"], "ip": _clean_ip(m["ip"]),
                         "detail": f"{m['method']}{' (invalid user)' if m['invalid'] else ''}"}
            elif m := _ACCEPTED.search(message):
                event = {"kind": "success", "user": m["user"], "ip": _clean_ip(m["ip"]),
                         "detail": m["method"]}
            elif m := _INVALID.search(message):
                event = {"kind": "invalid_user", "user": m["user"], "ip": _clean_ip(m["ip"]),
                         "detail": "unknown account"}
            elif m := _MAXTRIES.search(message):
                event = {"kind": "max_attempts", "user": m["user"], "ip": _clean_ip(m["ip"]),
                         "detail": "maximum authentication attempts exceeded"}
        elif proc == "sudo":
            if m := _SUDO.match(message):
                event = {"kind": "sudo", "user": m["user"], "ip": "local",
                         "detail": f"ran as {m['runas']}: {clip(m['cmd'], 80)}"}

        if event:
            events.append({"time": moment, "line": number, **event})
    return events


def _parse_keycloak(lines: list[str]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except (json.JSONDecodeError, RecursionError):
            continue
        if not isinstance(record, dict) or record.get("loggerName") != "org.keycloak.events":
            continue
        message = str(record.get("message", ""))
        fields = {k: (quoted or bare) for k, quoted, bare in _KV.findall(message)}
        event_type = fields.get("type", "")
        if event_type not in ("LOGIN_ERROR", "LOGIN"):
            continue
        try:
            moment = _naive_utc(datetime.fromisoformat(str(record["timestamp"]).replace("Z", "+00:00")))
        except (KeyError, ValueError):
            continue
        user = fields.get("username") or fields.get("userId") or "unknown"
        events.append({
            "time": moment, "line": number,
            "kind": "failed" if event_type == "LOGIN_ERROR" else "success",
            "user": user, "ip": _clean_ip(fields.get("ipAddress", "")),
            "detail": fields.get("error", "login") if event_type == "LOGIN_ERROR" else "login",
        })
    return events


def _burst(times: list[datetime]) -> tuple[datetime, datetime, int] | None:
    """The first run of >= 5 failures that fit inside the brute-force window."""
    start = 0
    for end, moment in enumerate(times):
        while moment - times[start] > BRUTE_FORCE_WINDOW:
            start += 1
        if end - start + 1 >= BRUTE_FORCE_FAILURES:
            count = end - start + 1
            # Extend while later failures keep the burst going.
            return times[start], times[end], count
    return None


def analyze_log(
    raw: bytes,
    *,
    filename: str,
    year: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    truncated = len(lines) > MAX_LINES
    lines = lines[:MAX_LINES]

    first = next((ln for ln in lines if ln.strip()), "")
    fmt = "keycloak-json" if first.lstrip().startswith("{") else "syslog-auth"
    events = _parse_keycloak(lines) if fmt == "keycloak-json" else _parse_syslog(lines, year, now)
    events.sort(key=lambda e: (e["time"], e["line"]))

    failures: dict[str, list[dict[str, Any]]] = defaultdict(list)
    successes: dict[str, list[dict[str, Any]]] = defaultdict(list)
    users_tried: dict[str, set[str]] = defaultdict(set)
    ips_per_user: dict[str, set[str]] = defaultdict(set)
    failures_per_user: dict[str, int] = defaultdict(int)
    service = "Keycloak" if fmt == "keycloak-json" else "SSH"

    for event in events:
        ip = event["ip"]
        if event["kind"] in ("failed", "invalid_user", "max_attempts"):
            users_tried[ip].add(event["user"])
        if event["kind"] == "failed":
            failures[ip].append(event)
            failures_per_user[event["user"]] += 1
            ips_per_user[event["user"]].add(ip)
        elif event["kind"] == "success":
            successes[ip].append(event)

    findings: list[dict[str, Any]] = []
    flagged_ips: list[str] = []
    detections: list[dict[str, Any]] = []

    for ip, items in failures.items():
        burst = _burst([e["time"] for e in items])
        if not burst:
            continue
        start, end, count = burst
        flagged_ips.append(ip)
        detections.append({"time": start, "kind": "detection",
                           "summary": f"Brute force: {count} failed logins from {ip} within {int((end - start).total_seconds())}s"})
        findings.append(make_finding(
            title=f"Brute-force attack on {service} from {ip}",
            severity="high", category="detection", source="log_analyze", target=ip,
            detail=(f"{len(items)} failed logins from {ip} in total; {count} of them within "
                    f"{BRUTE_FORCE_WINDOW.seconds} seconds ({start:%Y-%m-%d %H:%M:%S} to {end:%H:%M:%S})."),
            evidence=f"Users tried: {', '.join(sorted(users_tried[ip])[:8])}",
            recommendation="Block the source, enable lockout or rate limiting, and check whether any account was then accessed.",
            confidence="high",
            remediation={"kind": "block_source", "ip": ip, "service": service.lower()},
        ))
        # Rule 100103: a success shortly after the burst.
        for ok in successes.get(ip, []):
            if start < ok["time"] <= end + COMPROMISE_WINDOW:
                detections.append({"time": ok["time"], "kind": "detection",
                                   "summary": f"Possible account compromise: {ip} logged in as {ok['user']} after the failures"})
                findings.append(make_finding(
                    title=f"Successful login as '{ok['user']}' from {ip} right after a brute-force attack",
                    severity="critical", category="detection", source="log_analyze", target=ip,
                    detail=(f"{ip} failed repeatedly and then logged in as '{ok['user']}' at "
                            f"{ok['time']:%Y-%m-%d %H:%M:%S} ({ok['detail']}). Treat the account as compromised until proven otherwise."),
                    evidence=f"Log line {ok['line']}",
                    recommendation="Disable the account, reset its credentials, review what it did, and look for persistence.",
                    confidence="high",
                    remediation={"kind": "investigate_compromise", "user": ok["user"], "ip": ip,
                                 "service": service.lower()},
                ))
                break

    for ip, names in users_tried.items():
        if ip not in flagged_ips and len(names) >= SPRAY_USERNAMES:
            flagged_ips.append(ip)
            findings.append(make_finding(
                title=f"Password spraying or user enumeration from {ip}",
                severity="medium", category="detection", source="log_analyze", target=ip,
                detail=f"{ip} tried {len(names)} different usernames.",
                evidence=f"Users tried: {', '.join(sorted(names)[:8])}",
                recommendation="Block the source and use key-based or multi-factor authentication.",
                confidence="medium",
                remediation={"kind": "block_source", "ip": ip, "service": service.lower()},
            ))

    for user, count in failures_per_user.items():
        if count >= 10 and len(ips_per_user[user]) >= 3:
            findings.append(make_finding(
                title=f"Distributed guessing against account '{user}'",
                severity="high", category="detection", source="log_analyze", target=user,
                detail=f"{count} failed logins for '{user}' came from {len(ips_per_user[user])} different addresses.",
                recommendation="Require multi-factor authentication and add lockout for this account.",
                confidence="medium",
                remediation={"kind": "enable_bruteforce_protection", "service": service.lower()},
            ))

    root_fail = sum(1 for e in events if e["kind"] == "failed" and e["user"] == "root")
    if root_fail >= 3 and fmt == "syslog-auth":
        findings.append(make_finding(
            title="Repeated failed logins for 'root'", severity="medium", category="detection",
            source="log_analyze", target="root",
            detail=f"{root_fail} failed password attempts for the root account.",
            recommendation="Disable direct root login over SSH (PermitRootLogin no).",
            confidence="high", remediation={"kind": "disable_root_login"},
        ))
    for e in events:
        if e["kind"] == "success" and e["user"] == "root" and e["detail"] == "password" and fmt == "syslog-auth":
            findings.append(make_finding(
                title=f"Root logged in with a password from {e['ip']}", severity="medium",
                category="detection", source="log_analyze", target="root",
                detail=f"At {e['time']:%Y-%m-%d %H:%M:%S}, line {e['line']}.",
                recommendation="Disable root password login; use key-based logins for named accounts.",
                confidence="high", remediation={"kind": "disable_root_login"},
            ))
            break

    counts = {k: sum(1 for e in events if e["kind"] == k)
              for k in ("failed", "success", "invalid_user", "max_attempts", "sudo")}
    sources = sorted(
        ({"ip": ip, "failed": len(failures.get(ip, [])), "success": len(successes.get(ip, [])),
          "users": sorted(users_tried.get(ip, set()))[:6]}
         for ip in set(failures) | set(successes)),
        key=lambda s: (-s["failed"], s["ip"]),
    )[:10]

    timeline = [{"time": e["time"], "kind": e["kind"], "summary":
                 f"{e['kind'].replace('_', ' ')}: user {clip(e['user'], 40)} from {e['ip']} ({clip(e['detail'], 80)})"}
                for e in events if e["kind"] != "failed" or e["ip"] in flagged_ips]
    timeline += detections
    timeline.sort(key=lambda t: t["time"])
    timeline = [{"time": f"{t['time']:%Y-%m-%d %H:%M:%S}", "kind": t["kind"], "summary": t["summary"]}
                for t in timeline[:MAX_TIMELINE]]

    private = lambda ip: ip not in ("unknown", "local") and ipaddress.ip_address(ip).is_private  # noqa: E731
    return {
        "format": fmt,
        "file": {"name": filename, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        "lines_read": len(lines),
        "truncated": truncated,
        "period": {"start": f"{events[0]['time']:%Y-%m-%d %H:%M:%S}" if events else None,
                   "end": f"{events[-1]['time']:%Y-%m-%d %H:%M:%S}" if events else None,
                   "note": "Times are shown as written in the log; the log's time zone is not recorded."},
        "events_total": len(events),
        "counts": counts,
        "top_sources": [{**s, "internal": private(s["ip"])} for s in sources],
        "findings": number_findings(findings, "L"),
        "timeline": timeline,
        "iocs": {"ips": [ip for ip in flagged_ips if ip != "unknown"],
                 "users": sorted({u for ip in flagged_ips for u in users_tried[ip]})[:20]},
    }
