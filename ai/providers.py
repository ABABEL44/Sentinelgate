"""AI provider boundary.

Providers may interpret a chat message, but they never authorize or execute a
tool. Every proposal is still validated by ``PolicyEngine`` in the API layer.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Protocol

from ai.intent_parser import IntentParser


@dataclass(frozen=True)
class ChatReply:
    message: str
    proposal: dict[str, Any] | None = None
    provider: str = "deterministic"
    # A multi-step job such as {"type": "assess", ...}; the API runs it through
    # the same policy engine, one step at a time.
    workflow: dict[str, Any] | None = None


class ChatProvider(Protocol):
    def reply(self, message: str) -> ChatReply: ...


HELP_TEXT = (
    "I can help with:\n"
    "- scan 10.50.0.12 port 8080  (authorized sandbox target only)\n"
    "- assess 10.50.0.12 port 8080  (scan, find CVEs, plan fixes, build a report)\n"
    "- web check 10.50.0.12 port 8080  (security headers, banners, cookies; one safe request)\n"
    "- analyze samples/auth.log  (find brute force and suspicious logins)\n"
    "- triage file samples/suspicious_demo.sh  (hashes, indicators; never executed)\n"
    "- triage alerts samples/alerts.json  (rank Wazuh alerts)\n"
    "- analyze samples/capture.pcap  (packet capture: protocols, plaintext credentials, scan patterns)\n"
    "- verify <result id>  (re-scan and show what was fixed)\n"
    "Files must be inside the evidence folders. Fixes are exported as a script for a human to run."
)


class DeterministicProvider:
    """Offline fallback that supports the controlled scan grammar."""

    def __init__(self) -> None:
        self.parser = IntentParser()

    def reply(self, message: str) -> ChatReply:
        intent = self.parser.parse(message)
        if intent.action == "help":
            return ChatReply(HELP_TEXT)
        if intent.action in ("log_analyze", "file_triage", "alert_triage", "pcap_analyze"):
            if not intent.path:
                return ChatReply(
                    "Which file? Name it, for example 'analyze samples/auth.log'. "
                    "Use the Evidence list to see what is available.")
            return ChatReply(
                f"I prepared a {intent.tool.replace('_', ' ')} request for {intent.path}. "
                "The policy engine checks the file path before anything is read.",
                {"tool": intent.tool, "target_host": "", "target_port": None, "flags": [],
                 "params": {"path": intent.path}})
        if intent.action == "web_check":
            if intent.target is None or not intent.ports:
                return ChatReply("Please include one target and one port, for example: "
                                 "'web check 10.50.0.12 port 8080'.")
            return ChatReply("I prepared a web check (one safe GET request, run inside the sandbox). "
                             "The policy engine must authorize it first.",
                             {"tool": "web_check", "target_host": intent.target,
                              "target_port": intent.ports[0], "flags": []})
        if intent.action in ("nikto", "dir_enum", "tls_check", "gobuster"):
            labels = {"nikto": "a Nikto web scan", "dir_enum": "a directory/content scan",
                      "tls_check": "a TLS/SSL check", "gobuster": "a gobuster directory scan"}
            if intent.target is None or not intent.ports:
                return ChatReply(f"Please include one target and one port, for example: "
                                 f"'{intent.action.replace('_', ' ')} 10.50.0.12 port 8080'.")
            return ChatReply(f"I prepared {labels[intent.action]}, run inside the sandbox against an "
                             "authorized target only. The policy engine must authorize it first.",
                             {"tool": intent.action, "target_host": intent.target,
                              "target_port": intent.ports[0], "flags": []})
        if intent.action == "assess":
            if intent.target is None or not intent.ports:
                return ChatReply("Please include one target and one port, for example: "
                                 "'assess 10.50.0.12 port 8080'.")
            return ChatReply("Starting an assessment: scan, match vulnerabilities, plan fixes, build a report. "
                             "Every step goes through the policy engine.",
                             workflow={"type": "assess", "host": intent.target, "port": intent.ports[0]})
        if intent.action == "verify":
            return ChatReply("Re-scanning the same target and comparing with the earlier assessment.",
                             workflow={"type": "verify", "vuln_id": intent.artifact_id})
        if intent.action != "network_scan":
            return ChatReply(
                "I can help propose an authorized sandbox Nmap scan. "
                "For example: 'scan 10.50.0.12 port 8080'.",
            )
        if intent.target is None or not intent.ports:
            return ChatReply(
                "Please include one target and one port, for example: "
                "'scan 10.50.0.12 port 8080'.",
            )
        return ChatReply(
            "I prepared a scan proposal. The policy engine must authorize it "
            "before anything can run.",
            {
                "tool": intent.tool,
                "target_host": intent.target,
                "target_port": intent.ports[0],
                "flags": intent.flags or ["-sV"],
            },
        )


class OpenAIProvider:
    """Optional Responses-API provider for structured, non-authoritative proposals."""

    _FORMAT = {
        "type": "json_schema",
        "name": "security_assistant_reply",
        "strict": True,
        "schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["assistant_message", "action", "tool", "target_host", "target_port", "flags"],
            "properties": {
                "assistant_message": {"type": "string"},
                "action": {"type": "string", "enum": ["respond", "propose_tool"]},
                "tool": {"type": "string"},
                "target_host": {"type": "string"},
                "target_port": {"type": "integer", "minimum": 0, "maximum": 65535},
                "flags": {"type": "array", "items": {"type": "string"}},
            },
        },
    }

    def __init__(self, api_key: str, model: str | None = None) -> None:
        from openai import OpenAI

        self.client = OpenAI(api_key=api_key)
        self.model = model or os.getenv("OPENAI_MODEL", "gpt-5-mini")

    def reply(self, message: str) -> ChatReply:
        response = self.client.responses.create(
            model=self.model,
            store=False,
            instructions=(
                "You are a cybersecurity assistant for an isolated lab. "
                "Never claim a scan ran. Only propose a tool when the user "
                "explicitly asks for a scan and provides a target and port. "
                "Use nmap for network scans. Do not propose shell commands, "
                "credentials, or non-sandbox targets. Policy enforcement is "
                "outside your control."
            ),
            input=message,
            text={"format": self._FORMAT},
        )
        data = json.loads(response.output_text)
        if data["action"] != "propose_tool":
            return ChatReply(data["assistant_message"], provider="openai")
        return ChatReply(
            data["assistant_message"],
            {
                "tool": data["tool"],
                "target_host": data["target_host"],
                "target_port": data["target_port"],
                "flags": data["flags"],
            },
            provider="openai",
        )


def build_provider() -> ChatProvider:
    """Use OpenAI only when a server-side API key is explicitly configured."""
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return DeterministicProvider()
    return OpenAIProvider(api_key)
