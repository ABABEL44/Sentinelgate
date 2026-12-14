"""Turn Nmap's text output into structured data.

Only the normal (human readable) output format is supported, because that is
what the sandbox adapter returns. The parser never raises on odd input; lines
it does not understand are ignored.
"""

from __future__ import annotations

import re
from typing import Any

_HOST = re.compile(r"^Nmap scan report for (?:(\S+) \((\S+)\)|(\S+))\s*$")
_PORT = re.compile(r"^(\d{1,5})/(tcp|udp)\s+(\S+)\s+(\S+)\s*(.*?)\s*$")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
_BANNER = re.compile(r"^Starting Nmap (\S+)")

# (regex, product key used by the CVE data). The first group is the version.
_PRODUCTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"OpenSSH[ _/](\d[\w.]*)", re.I), "openssh"),
    (re.compile(r"Apache httpd (\d[\w.]*)", re.I), "apache_http_server"),
    (re.compile(r"Apache Tomcat(?:/Coyote JSP engine)?[ /](\d[\w.]*)", re.I), "tomcat"),
    (re.compile(r"vsftpd (\d[\w.]*)", re.I), "vsftpd"),
    (re.compile(r"ProFTPD (\d[\w.]*)", re.I), "proftpd"),
    (re.compile(r"Samba smbd (\d+\.\d+\.\d+[\w.]*)", re.I), "samba"),
    (re.compile(r"Exim smtpd (\d[\w.]*)", re.I), "exim"),
    (re.compile(r"Werkzeug httpd (\d[\w.]*)", re.I), "werkzeug"),
    (re.compile(r"nginx (\d[\w.]*)", re.I), "nginx"),
    (re.compile(r"OpenSSL[ /](\d[\w.]*)", re.I), "openssl"),
]


def identify_product(version_text: str) -> tuple[str | None, str | None]:
    """Return (product key, version) from an Nmap VERSION column, if known."""
    for pattern, key in _PRODUCTS:
        match = pattern.search(version_text)
        if match:
            return key, match.group(1).rstrip(".")
    return None, None


def parse_nmap(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {"scanner": None, "hosts": []}
    host: dict[str, Any] | None = None

    for line in text.splitlines():
        banner = _BANNER.match(line)
        if banner:
            result["scanner"] = f"Nmap {banner.group(1)}"
            continue

        found = _HOST.match(line)
        if found:
            hostname, ip, plain = found.groups()
            host = {
                "address": ip or plain,
                "hostname": hostname if ip else None,
                "ports": [],
                "script_cves": [],
            }
            result["hosts"].append(host)
            continue

        if host is None:
            continue

        port = _PORT.match(line)
        if port:
            number, proto, state, service, rest = port.groups()
            product, version = identify_product(rest)
            host["ports"].append({
                "port": int(number),
                "protocol": proto,
                "state": state,
                "service": service,
                "version_text": rest,
                "product": product,
                "version": version,
            })
            continue

        # Lines from NSE scripts start with "|" or "|_".
        if line.startswith("|"):
            for cve in _CVE.findall(line):
                if cve not in host["script_cves"]:
                    host["script_cves"].append(cve)

    return result
