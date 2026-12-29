"""
AI Intent Parser

Converts a user's natural-language request into a structured intent.

Important:
    This module does NOT authorize or execute tools.

    Flow:

        User request
             |
             v
        IntentParser
             |
             v
        Structured intent
             |
             v
        PolicyEngine
             |
        +----+----+
        |         |
      DENY      ALLOW
                  |
                  v
              Tool Router
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ParsedIntent:
    """
    Structured representation of a user's requested action.
    """

    action: str
    tool: str | None = None
    target: str | None = None
    ports: list[int] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    confidence: float = 0.0
    raw_input: str = ""
    path: str | None = None          # evidence file named in the message
    artifact_id: str | None = None   # saved result named in the message

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "tool": self.tool,
            "target": self.target,
            "ports": self.ports,
            "flags": self.flags,
            "confidence": self.confidence,
            "raw_input": self.raw_input,
            "path": self.path,
            "artifact_id": self.artifact_id,
        }


class IntentParser:
    """
    Initial deterministic intent parser.

    This is deliberately NOT an LLM yet.

    The parser extracts obvious intent from controlled patterns.
    PolicyEngine remains responsible for authorization.
    """

    def parse(self, text: str) -> ParsedIntent:
        if not isinstance(text, str):
            raise TypeError("Intent input must be a string")

        text = text.strip()

        if not text:
            return ParsedIntent(
                action="unknown",
                confidence=1.0,
                raw_input=text,
            )

        normalized = text.lower()

        extra = self._parse_analysis(text, normalized)
        if extra is not None:
            return extra

        # ---------------------------------------------------------
        # Nmap / network scanning
        # ---------------------------------------------------------

        if "nmap" in normalized or "scan" in normalized:
            target = self._extract_target(text)
            ports = self._extract_ports(text)
            flags = self._extract_flags(normalized)

            return ParsedIntent(
                action="network_scan",
                tool="nmap",
                target=target,
                ports=ports,
                flags=flags,
                confidence=0.85,
                raw_input=text,
            )

        # ---------------------------------------------------------
        # Unknown intent
        # ---------------------------------------------------------

        return ParsedIntent(
            action="unknown",
            confidence=0.20,
            raw_input=text,
        )

    def _parse_analysis(self, text: str, normalized: str) -> "ParsedIntent | None":
        """Evidence analysis, assessment and help requests (all still need policy approval)."""
        import re

        def done(action: str, tool: str | None = None, **kw) -> ParsedIntent:
            return ParsedIntent(action=action, tool=tool, confidence=0.8, raw_input=text, **kw)

        words = set(re.findall(r"[a-z][a-z-]*", normalized))
        artifact = re.search(r"\b[0-9a-f]{32}\b", normalized)
        path = self._extract_path(text)

        if words & {"verify", "retest", "recheck"} and artifact:
            return done("verify", artifact_id=artifact.group(0))
        if (words & {"assess", "assessment", "vulnerability", "vulnerabilities"}
                and "log" not in words):
            return done("assess", "nmap", target=self._extract_target(text),
                        ports=self._extract_ports(text))
        if ("web" in words or "headers" in words) and self._extract_target(text):
            return done("web_check", "web_check", target=self._extract_target(text),
                        ports=self._extract_ports(text))
        if (words & {"nikto"} or (words & {"vulnerabilities", "vulns"} and "web" in words)) and self._extract_target(text):
            return done("nikto", "nikto", target=self._extract_target(text), ports=self._extract_ports(text))
        if (words & {"gobuster"}) and self._extract_target(text):
            return done("gobuster", "gobuster", target=self._extract_target(text), ports=self._extract_ports(text))
        if (words & {"directories", "directory", "paths", "dirbuster", "dirb"}
                or ("discovery" in words and "content" in words)) and self._extract_target(text):
            return done("dir_enum", "dir_enum", target=self._extract_target(text), ports=self._extract_ports(text))
        if (words & {"tls", "ssl", "certificate", "cert", "https"}) and self._extract_target(text):
            return done("tls_check", "tls_check", target=self._extract_target(text), ports=self._extract_ports(text))
        if (words & {"pcap", "packet", "packets", "capture", "wireshark", "tcpdump", "traffic"}
                or (path and path.lower().endswith((".pcap", ".pcapng")))):
            return done("pcap_analyze", "pcap_analyze", path=path)
        if words & {"alert", "alerts", "wazuh"}:
            return done("alert_triage", "alert_triage", path=path)
        if words & {"log", "logs", "brute", "forensic", "forensics", "timeline"} or (
                path and path.lower().endswith(".log")):
            return done("log_analyze", "log_analyze", path=path)
        if words & {"file", "malware", "suspicious", "triage", "hash", "sample"} or (
                path and not path.lower().endswith((".log", ".json"))):
            return done("file_triage", "file_triage", path=path)
        if words & {"help", "evidence", "capabilities"} or "what can you do" in normalized:
            return done("help")
        return None

    @staticmethod
    def _extract_path(text: str) -> str | None:
        import re

        match = re.search(
            r"(?<![\w/.-])((?:[\w-]+/)*[\w][\w.-]*\.(?:log|json|txt|sh|py|ps1|exe|bin|csv|php|js|bat|dll|zip|doc|docx|pdf|pcap|pcapng))\b",
            text,
        )
        return match.group(1) if match else None

    @staticmethod
    def _extract_target(text: str) -> str | None:
        """
        Extract a simple IPv4 address or hostname.

        This is intentionally conservative.
        """

        import re

        ipv4 = re.search(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            text,
        )

        if ipv4:
            return ipv4.group(0)

        # Match the whole dotted name, so "lab-webapp.internal.test" is not
        # cut short to "lab-webapp.internal".
        hostname = re.search(
            r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|local|internal|test)\b",
            text,
        )

        if hostname:
            return hostname.group(0)

        return None

    @staticmethod
    def _extract_ports(text: str) -> list[int]:
        """
        Extract explicit ports from phrases such as:

            port 80
            ports 80,443
            22 80 443

        Only ports explicitly identified as ports are extracted.
        """

        import re

        matches = re.findall(
            r"\bport[s]?\s+([0-9,\-\s]+)",
            text.lower(),
        )

        ports: list[int] = []

        for match in matches:
            for value in re.findall(r"\b\d{1,5}\b", match):
                port = int(value)

                if 1 <= port <= 65535:
                    ports.append(port)

        return sorted(set(ports))

    @staticmethod
    def _extract_flags(normalized: str) -> list[str]:
        """
        Extract known nmap-style flags.

        The parser only recognizes known flags.
        """

        # "-p" is deliberately not here: the port is passed separately and
        # the sandbox adapter adds "-p <port>" itself.
        known_flags = [
            "-sV",
            "-sC",
            "-O",
            "-A",
            "-Pn",
        ]

        # Compare whole words only, so ordinary text such as "-safe" or
        # "re-assess" is never mistaken for an Nmap flag.
        words = {word.strip(".,;:!?()[]\"'") for word in normalized.split()}

        flags: list[str] = []

        for flag in known_flags:
            if flag.lower() in words:
                flags.append(flag)

        return flags


def parse_intent(text: str) -> dict[str, Any]:
    """
    Convenience function for callers that want a dictionary.
    """

    parser = IntentParser()
    return parser.parse(text).to_dict()
