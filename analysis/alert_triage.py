"""Rank Wazuh alerts (alerts.json) so an analyst sees the important ones first."""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from typing import Any

from analysis.common import clip, make_finding, number_findings

MAX_ALERTS = 50_000
CUSTOM_RULES = {"100100", "100101", "100102", "100103"}  # the lab's own rules


def _load(text: str) -> list[dict[str, Any]]:
    text = text.strip()
    if text.startswith("["):
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, RecursionError):
            return []
        return [a for a in data if isinstance(a, dict)][:MAX_ALERTS]
    alerts: list[dict[str, Any]] = []
    for line in text.splitlines()[:MAX_ALERTS]:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except (json.JSONDecodeError, RecursionError):
            continue
        if isinstance(item, dict):
            alerts.append(item)
    return alerts


def _level(alert: dict[str, Any]) -> int:
    rule = alert.get("rule")
    try:
        return max(0, min(15, int((rule if isinstance(rule, dict) else {}).get("level", 0))))
    except (TypeError, ValueError):
        return 0


def _priority(alert: dict[str, Any]) -> int:
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    score = _level(alert) * 6
    if str(rule.get("id", "")) in CUSTOM_RULES:
        score += 15
    mitre = rule.get("mitre", {}) if isinstance(rule.get("mitre"), dict) else {}
    if "T1110" in (mitre.get("id") or []):
        score += 8
    return min(score, 100)


def _band(priority: int) -> str:
    return "critical" if priority >= 85 else "high" if priority >= 60 else "medium" if priority >= 35 else "low"


def triage_alerts(raw: bytes, *, filename: str) -> dict[str, Any]:
    alerts = _load(raw.decode("utf-8", errors="replace"))
    groups: dict[str, dict[str, Any]] = {}
    agents: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    mitre_seen: Counter[str] = Counter()
    per_agent_rules: dict[str, set[str]] = defaultdict(set)

    for alert in alerts:
        rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
        rid = str(rule.get("id", "?"))
        agent = str((alert.get("agent") or {}).get("name", "unknown")) if isinstance(alert.get("agent"), dict) else "unknown"
        data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
        srcip = str(data.get("srcip", "")) or ""
        agents[agent] += 1
        per_agent_rules[agent].add(rid)
        if srcip:
            sources[srcip] += 1
        mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
        for tech in mitre.get("id") or []:
            mitre_seen[str(tech)] += 1
        group = groups.setdefault(rid, {
            "rule_id": rid, "description": clip(rule.get("description", ""), 160),
            "level": _level(alert), "priority": _priority(alert), "count": 0,
            "agents": set(), "sources": set(), "first": None, "last": None,
            "mitre": [str(t) for t in (mitre.get("id") or [])][:5],
        })
        group["count"] += 1
        group["agents"].add(agent)
        if srcip:
            group["sources"].add(srcip)
        ts = str(alert.get("timestamp", ""))
        if ts:
            group["first"] = min(filter(None, [group["first"], ts]))
            group["last"] = max(filter(None, [group["last"], ts]))

    ranked = sorted(groups.values(), key=lambda g: (-g["priority"], -g["count"], g["rule_id"]))
    out_groups = [{**g, "band": _band(g["priority"]), "agents": sorted(g["agents"])[:10],
                   "sources": sorted(g["sources"])[:10]} for g in ranked[:25]]

    findings = []
    for g in out_groups:
        if g["band"] in ("critical", "high"):
            findings.append(make_finding(
                title=f"{g['description'] or 'Rule ' + g['rule_id']} (rule {g['rule_id']})",
                severity=g["band"], category="alert", source="alert_triage",
                target=", ".join(g["sources"][:3]) or ", ".join(g["agents"][:3]),
                detail=f"{g['count']} alert(s), level {g['level']}, on {', '.join(g['agents'])}.",
                evidence=f"Window: {g['first']} to {g['last']}",
                recommendation="Review the matching events and confirm whether the activity was expected.",
                confidence="medium",
            ))
    return {
        "file": {"name": filename, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        "alerts_total": len(alerts),
        "groups": out_groups,
        "top_agents": agents.most_common(5),
        "top_sources": sources.most_common(5),
        "mitre": mitre_seen.most_common(8),
        "findings": number_findings(findings, "A"),
        "iocs": {"ips": [ip for ip, _ in sources.most_common(10)]},
    }
