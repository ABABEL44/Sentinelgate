"""Match services found by a scan against a local CVE data file.

This works offline. It compares the *version banner* of each service with the
affected ranges in the data file, so it can be wrong in both directions:

* Linux distributions often patch a bug without changing the version number,
  so a match may be a false positive.
* A service that hides its version, or a CVE missing from the data file, is
  not reported at all.

Findings therefore carry ``confidence: medium`` and say what to verify.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from analysis.common import make_finding, severity_from_cvss, sort_findings
from analysis.scan_parser import parse_nmap
from analysis.versions import in_range

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB = ROOT / "data" / "cve_seed.json"
NVD_DB = ROOT / "data" / "cve_nvd.json"
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")

PRODUCT_NAMES = {
    "openssh": "OpenSSH", "apache_http_server": "Apache HTTP Server",
    "tomcat": "Apache Tomcat", "vsftpd": "vsftpd", "proftpd": "ProFTPD",
    "samba": "Samba", "exim": "Exim", "werkzeug": "Werkzeug",
    "nginx": "nginx", "openssl": "OpenSSL",
}


def product_name(key: str) -> str:
    return PRODUCT_NAMES.get(key, key)


# Services that are risky simply by being reachable.
_EXPOSURES: dict[str, tuple[str, str, str]] = {
    "telnet": ("high", "Telnet sends passwords in clear text.",
               "Disable Telnet and use SSH instead."),
    "ftp": ("medium", "FTP sends passwords and files in clear text.",
            "Use SFTP or FTPS, or restrict FTP to a trusted network."),
    "tftp": ("high", "TFTP has no authentication.",
             "Disable TFTP or restrict it to a management network."),
    "shell": ("high", "The remote shell (rsh) service trusts the network.",
              "Disable rsh and use SSH."),
    "login": ("high", "The rlogin service trusts the network.",
              "Disable rlogin and use SSH."),
    "exec": ("high", "The rexec service sends passwords in clear text.",
             "Disable rexec and use SSH."),
    "vnc": ("medium", "VNC is exposed to the network.",
            "Tunnel VNC through SSH or a VPN and require strong passwords."),
    "microsoft-ds": ("medium", "SMB file sharing is exposed to the network.",
                     "Restrict SMB to trusted hosts with a firewall."),
    "netbios-ssn": ("medium", "NetBIOS file sharing is exposed to the network.",
                    "Restrict NetBIOS to trusted hosts with a firewall."),
    "ms-wbt-server": ("medium", "Remote Desktop is exposed to the network.",
                      "Put RDP behind a VPN and enable network-level authentication."),
    "mysql": ("medium", "A database port is reachable from the scanned network.",
              "Bind the database to localhost or restrict it with a firewall."),
    "postgresql": ("medium", "A database port is reachable from the scanned network.",
                   "Bind the database to localhost or restrict it with a firewall."),
    "redis": ("high", "Redis is reachable and is often run without a password.",
              "Bind Redis to localhost and require authentication."),
    "mongodb": ("high", "MongoDB is reachable and is often run without authentication.",
                "Bind MongoDB to localhost and enable authentication."),
    "memcached": ("high", "Memcached is reachable and has no authentication.",
                  "Bind Memcached to localhost or restrict it with a firewall."),
}


def _read_entries(path: Path) -> tuple[str, list[dict[str, Any]], int]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    entries, skipped = [], 0
    for entry in raw.get("entries", []):
        try:
            if not _CVE_ID.match(entry["id"]) or not isinstance(entry["product"], str):
                raise ValueError("bad id or product")
            ranges = entry["ranges"]
            if not isinstance(ranges, list) or not ranges:
                raise ValueError("no ranges")
            for rng in ranges:
                if not any(k in rng for k in ("introduced", "fixed", "last_affected")):
                    raise ValueError("empty range")
            entries.append(entry)
        except (KeyError, ValueError, TypeError):
            skipped += 1
    return str(raw.get("version", "unknown")), entries, skipped


def load_db(path: str | Path | None = None) -> dict[str, Any]:
    """Load and validate CVE data. Bad entries are skipped and counted.

    The curated seed is always loaded; if ``data/cve_nvd.json`` exists (made by
    scripts/import_nvd.py) it is added. For a CVE in both, the curated entry wins.
    """
    main_path = Path(path or os.environ.get("CVE_DB_PATH") or DEFAULT_DB)
    version, entries, skipped = _read_entries(main_path)
    extra = Path(os.environ.get("CVE_NVD_PATH") or NVD_DB)
    if path is None and extra.is_file():
        try:
            extra_version, more, more_skipped = _read_entries(extra)
        except (OSError, ValueError):
            more, more_skipped, extra_version = [], 1, "unreadable"
        seen = {(e["id"], e["product"]) for e in entries}
        entries += [e for e in more if (e["id"], e["product"]) not in seen]
        skipped += more_skipped
        version = f"{version} + {extra_version}"
    return {"version": version, "entries": entries, "skipped_entries": skipped}


def _matches(entry: dict[str, Any], version: str) -> bool:
    for rng in entry["ranges"]:
        try:
            if in_range(version, rng.get("introduced"), rng.get("fixed"), rng.get("last_affected")):
                return True
        except ValueError:
            return False  # unparseable version: do not guess
    return False


def assess_scan(scan_text: str, db: dict[str, Any] | None = None) -> dict[str, Any]:
    """Parse an Nmap result and return services plus findings."""
    db = db or load_db()
    scan = parse_nmap(scan_text)
    findings: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    by_id = {entry["id"]: entry for entry in db["entries"]}

    for host in scan["hosts"]:
        for port in host["ports"]:
            if port["state"] != "open":
                continue
            where = f"{host['address']}:{port['port']}/{port['protocol']}"
            services.append({
                "target": where,
                "service": port["service"],
                "product": port["product"],
                "version": port["version"],
                "banner": port["version_text"],
            })

            if port["product"] and port["version"]:
                for entry in db["entries"]:
                    if entry["product"] == port["product"] and _matches(entry, port["version"]):
                        findings.append(_cve_finding(entry, where, port))

            exposure = _EXPOSURES.get(port["service"])
            if exposure:
                severity, detail, advice = exposure
                findings.append(make_finding(
                    title=f"Exposed {port['service']} service on {where}",
                    severity=severity, category="exposure", source="vuln_assess",
                    target=where, detail=detail, evidence=port["version_text"] or port["service"],
                    recommendation=advice, confidence="high",
                    remediation={"kind": "restrict_service", "service": port["service"],
                                 "port": port["port"], "protocol": port["protocol"]},
                ))

        for cve in host["script_cves"]:
            if any(f["cve"] == cve and f["target"].startswith(host["address"]) for f in findings):
                continue  # already found through version matching
            entry = by_id.get(cve)
            cvss = entry["cvss"] if entry else None
            findings.append(make_finding(
                title=f"{cve} reported by an Nmap script on {host['address']}",
                severity=severity_from_cvss(cvss), category="vulnerability",
                source="vuln_assess", target=host["address"],
                detail=(entry["summary"] if entry else
                        "Reported by an Nmap script. Details are not in the local CVE data."),
                evidence="Nmap script output mentions this CVE",
                recommendation=(f"Fix: {entry['fixed_in']}." if entry else
                                "Look the CVE up on https://nvd.nist.gov and apply the vendor fix."),
                confidence="medium", cve=cve, cvss=cvss,
                references=entry["references"] if entry else
                [f"https://nvd.nist.gov/vuln/detail/{cve}"],
            ))

    return {
        "scanner": scan["scanner"],
        "hosts": [h["address"] for h in scan["hosts"]],
        "services": services,
        "findings": sort_findings(findings),
        "cve_db": {"version": db["version"], "entries": len(db["entries"]),
                   "skipped_entries": db["skipped_entries"]},
    }


def _cve_finding(entry: dict[str, Any], where: str, port: dict[str, Any]) -> dict[str, Any]:
    cvss = entry.get("cvss")
    return make_finding(
        title=f"{entry['id']}: {product_name(port['product'])} {port['version']} on {where}",
        severity=severity_from_cvss(cvss), category="vulnerability", source="vuln_assess",
        target=where, detail=entry["summary"],
        evidence=f"Service banner: {port['version_text']}",
        recommendation=(
            f"Fix: {entry['fixed_in']}. This match is based on the version banner; "
            "distributions often back-port fixes, so confirm with the package "
            "changelog before treating it as confirmed."
        ),
        confidence="medium", cve=entry["id"], cvss=cvss,
        references=entry.get("references", []),
        remediation={"kind": "upgrade_package", "product": port["product"],
                     "installed": port["version"], "fixed_in": entry["fixed_in"],
                     "cve": entry["id"], "port": port["port"]},
    )


def compare_assessments(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Which findings were fixed, which remain and which are new?"""
    def key(finding: dict[str, Any]) -> tuple[str, str]:
        return (finding.get("cve") or finding["title"].split(" on ")[0], finding["target"])

    old = {key(f): f for f in before["findings"]}
    new = {key(f): f for f in after["findings"]}
    return {
        "resolved": [old[k] for k in old if k not in new],
        "still_open": [new[k] for k in new if k in old],
        "new": [new[k] for k in new if k not in old],
    }
