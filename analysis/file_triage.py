"""Static triage of a suspicious file. The file is only READ, never executed.

The verdict is deliberately modest: "no indicators found" does not prove a
file is safe, and "indicators found" is a lead for a human, not a conviction.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any

from analysis.common import clip, defang, make_finding, number_findings

MAX_READ = 5 * 1024 * 1024

_MAGIC = [
    (b"MZ", "Windows executable (PE)"),
    (b"\x7fELF", "Linux executable (ELF)"),
    (b"%PDF", "PDF document"),
    (b"PK\x03\x04", "ZIP archive (also Office/JAR/APK)"),
    (b"\x1f\x8b", "gzip archive"),
    (b"#!", "script (shebang)"),
    (b"\xd0\xcf\x11\xe0", "legacy Office document (OLE)"),
    (b"Rar!", "RAR archive"),
]

# (id, title, severity, regex, why)
_RULES = [
    ("reverse_shell", "Reverse-shell pattern", "critical",
     re.compile(rb"/dev/tcp/|bash\s+-i\s*>&|nc(?:at)?\s+(?:-\w+\s+)*-e\s|socket\.socket\(.{0,80}\bsubprocess|mkfifo\s+\S+\s*;?\s*nc\b", re.I | re.S),
     "Opens a network connection and hands a shell to a remote machine."),
    ("encoded_powershell", "Encoded PowerShell command", "high",
     re.compile(rb"powershell(?:\.exe)?[^\n]{0,60}-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I),
     "Hides a PowerShell payload in Base64, a common malware technique."),
    ("download_exec", "Download-and-execute", "high",
     re.compile(rb"(?:curl|wget)[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|IEX\s*\(.{0,40}DownloadString|Invoke-Expression.{0,60}(?:DownloadString|WebClient)", re.I),
     "Fetches code from the network and runs it immediately."),
    ("webshell", "Web-shell pattern", "high",
     re.compile(rb"<\?php[^?]{0,200}\b(?:eval|assert|system|passthru|shell_exec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)", re.I | re.S),
     "Runs attacker-supplied input as code on a web server."),
    ("mimikatz", "Credential-dumping tool reference", "high",
     re.compile(rb"mimikatz|sekurlsa::|lsadump::", re.I),
     "Names a tool or command used to steal Windows credentials."),
    ("private_key", "Private key material", "high",
     re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
     "A private key stored in a file can be stolen and reused."),
    ("persistence", "Persistence mechanism", "medium",
     re.compile(rb"crontab\s+-|/etc/cron\.|CurrentVersion\\Run|schtasks\s+/create|systemctl\s+enable", re.I),
     "Makes something start again after a reboot or logout."),
    ("base64_blob", "Large Base64 blob", "low",
     re.compile(rb"[A-Za-z0-9+/]{400,}={0,2}"),
     "Long encoded strings can hide a payload (also used by harmless data)."),
]
# Built at runtime so this source file never contains the real test signature.
_EICAR = re.compile(rb"EICAR-STANDARD-ANTIVIRUS-TEST-FILE")

_URL = re.compile(rb"https?://[^\s\"'<>)\]]{4,200}", re.I)
_IPV4 = re.compile(rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def detect_type(data: bytes) -> str:
    for magic, name in _MAGIC:
        if data.startswith(magic):
            return name
    sample = data[:2048]
    if sample and all(b in b"\t\n\r" or 32 <= b < 127 or b >= 128 for b in sample) and b"\x00" not in sample:
        return "text"
    return "binary data"


def _safe(value: bytes) -> str:
    return clip(value.decode("utf-8", errors="replace"), 160)


def triage_file(raw: bytes, *, filename: str, full_size: int | None = None) -> dict[str, Any]:
    size = full_size if full_size is not None else len(raw)
    data = raw[:MAX_READ]
    ftype = detect_type(data)
    ent = round(entropy(data), 2)
    findings: list[dict[str, Any]] = []

    for rule_id, title, severity, pattern, why in _RULES:
        match = pattern.search(data)
        if match:
            findings.append(make_finding(
                title=title, severity=severity, category="file-indicator", source="file_triage",
                target=filename, detail=why, evidence=f"Matched text: {_safe(match.group(0)[:120])}",
                recommendation="Do not run the file. Keep the original untouched and review it in an isolated lab.",
                confidence="medium",
            ))
    if _EICAR.search(data):
        findings.append(make_finding(
            title="Antivirus test file marker", severity="info", category="file-indicator",
            source="file_triage", target=filename,
            detail="Contains the standard harmless antivirus test string. It is not real malware.",
            confidence="high",
        ))
    if ent >= 7.2 and len(data) > 1024 and ftype not in ("gzip archive", "ZIP archive (also Office/JAR/APK)"):
        findings.append(make_finding(
            title="High entropy (possibly packed or encrypted)", severity="medium",
            category="file-indicator", source="file_triage", target=filename,
            detail=f"Entropy {ent} of 8.0. Packed or encrypted content looks like random data.",
            confidence="low",
            recommendation="Unpack or analyse in a sandbox before trusting it.",
        ))
    if ftype.startswith(("Windows executable", "Linux executable")):
        findings.append(make_finding(
            title=f"File is a {ftype}", severity="info", category="file-indicator",
            source="file_triage", target=filename,
            detail="Executable files deserve extra care; this tool only inspects them statically.",
        ))
    lowered = filename.lower()
    if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|bat|js|vbs|ps1)$", lowered):
        findings.append(make_finding(
            title="Double file extension", severity="medium", category="file-indicator",
            source="file_triage", target=filename,
            detail="The name pretends to be a document but ends in an executable type.",
            confidence="high",
        ))

    urls = sorted({m.group(0).decode("ascii", "replace") for m in _URL.finditer(data)})[:20]
    ips = sorted({m.group(0).decode("ascii") for m in _IPV4.finditer(data)})[:20]

    rank = {"critical": 3, "high": 3, "medium": 2, "low": 1, "info": 0}
    top = max((rank[f["severity"]] for f in findings), default=0)
    verdict = ("suspicious: strong indicators found" if top == 3
               else "possibly suspicious: weak indicators found" if top >= 1 and any(rank[f["severity"]] >= 1 for f in findings)
               else "no indicators found (this does not prove the file is safe)")
    return {
        "file": {"name": filename, "size": size,
                 "sha256": hashlib.sha256(raw).hexdigest(), "md5": hashlib.md5(raw, usedforsecurity=False).hexdigest()},
        "type": ftype,
        "entropy": ent,
        "bytes_inspected": len(data),
        "truncated": size > len(data),
        "verdict": verdict,
        "findings": number_findings(findings, "T"),
        "iocs": {"urls": [defang(u) for u in urls], "ips": [defang(i) for i in ips]},
        "note": "Static analysis only. The file was never executed.",
    }
