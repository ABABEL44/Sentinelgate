"""Static analysis of a packet capture (.pcap) file.

The file is only ever READ and parsed byte-by-byte with Python's ``struct``
module — nothing is executed, no packets are replayed or sent, and no
network socket is ever opened. This mirrors the same "read a file, report
findings" pattern as log_analyzer.py and file_triage.py.

Supports the classic libpcap file format (the most common one; what
tcpdump/Wireshark write by default). Does not support the newer pcapng
format — if asked for, suggest converting with ``tshark -F pcap`` first.
"""

from __future__ import annotations

import ipaddress
import struct
from collections import Counter, defaultdict
from typing import Any

from analysis.common import clip, defang, make_finding, number_findings

MAX_PACKETS = 50_000  # a hard cap so a huge capture can't hang the process

# libpcap global header magic numbers (little/big endian, micro/nano timestamps)
_MAGIC = {
    0xA1B2C3D4: ("<", False), 0xD4C3B2A1: (">", False),
    0xA1B23C4D: ("<", True), 0x4D3CB2A1: (">", True),
}

_ETHERTYPE_IPV4 = 0x0800
_ETHERTYPE_ARP = 0x0806
_ETHERTYPE_IPV6 = 0x86DD
_ETHERTYPE_VLAN = 0x8100

_PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}

_PORT_SERVICE = {20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
                 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 3389: "RDP",
                 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 23396: "Unknown"}

_PLAINTEXT_PORTS = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP", 25: "SMTP"}


class PcapError(ValueError):
    pass


def _parse_global_header(data: bytes) -> tuple[str, bool, int]:
    if len(data) < 24:
        raise PcapError("File is too short to be a pcap capture.")
    magic = struct.unpack("<I", data[:4])[0]
    if magic not in _MAGIC:
        magic_be = struct.unpack(">I", data[:4])[0]
        if magic_be in _MAGIC:
            magic = magic_be
        else:
            raise PcapError("Not a recognized pcap file (bad magic number). "
                             "pcapng captures are not supported yet — try 'tshark -F pcap' to convert.")
    endian, nanosecond = _MAGIC[magic]
    snaplen = struct.unpack(endian + "I", data[16:20])[0]
    return endian, nanosecond, snaplen


def _iter_packets(data: bytes, endian: str):
    offset = 24
    n = len(data)
    while offset + 16 <= n:
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        if offset + incl_len > n:
            break  # truncated capture; stop cleanly rather than erroring
        yield ts_sec, incl_len, orig_len, data[offset:offset + incl_len]
        offset += incl_len


def _parse_ipv4(packet: bytes, eth_off: int) -> dict | None:
    if len(packet) < eth_off + 20:
        return None
    ihl = (packet[eth_off] & 0x0F) * 4
    if ihl < 20 or len(packet) < eth_off + ihl:
        return None
    proto = packet[eth_off + 9]
    src = str(ipaddress.IPv4Address(packet[eth_off + 12:eth_off + 16]))
    dst = str(ipaddress.IPv4Address(packet[eth_off + 16:eth_off + 20]))
    l4_off = eth_off + ihl
    sport = dport = None
    flags = None
    payload = b""
    if proto in (6, 17) and len(packet) >= l4_off + 4:
        sport, dport = struct.unpack(">HH", packet[l4_off:l4_off + 4])
        if proto == 6 and len(packet) >= l4_off + 14:  # TCP: data offset + flags
            data_off = (packet[l4_off + 12] >> 4) * 4
            flags = packet[l4_off + 13]
            payload = packet[l4_off + data_off:]
        elif proto == 17 and len(packet) >= l4_off + 8:  # UDP
            payload = packet[l4_off + 8:]
    return {"src": src, "dst": dst, "proto": proto, "sport": sport, "dport": dport,
            "flags": flags, "payload": payload}


def _looks_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _first_line(payload: bytes, limit: int = 300) -> str:
    try:
        text = payload[:limit].decode("utf-8", errors="replace")
    except Exception:
        return ""
    return text.split("\r\n")[0].split("\n")[0].strip()


def analyze_pcap(raw: bytes, *, filename: str) -> dict[str, Any]:
    endian, nanosecond, snaplen = _parse_global_header(raw)
    protocol_counts: Counter = Counter()
    talkers: Counter = Counter()  # (src, dst) pair -> packet count
    dest_ports_by_src: dict[str, set] = defaultdict(set)
    syn_only: Counter = Counter()  # src -> count of SYN packets (possible scan)
    plaintext_hits: list[dict[str, str]] = []
    dns_queries: set[str] = set()
    external_ips: set[str] = set()
    packet_count = 0
    truncated = False

    for _, incl_len, _orig_len, packet in _iter_packets(raw, endian):
        packet_count += 1
        if packet_count > MAX_PACKETS:
            truncated = True
            break
        eth_off = 14
        if len(packet) < eth_off:
            continue
        ethertype = struct.unpack(">H", packet[12:14])[0] if len(packet) >= 14 else 0
        if ethertype == _ETHERTYPE_VLAN and len(packet) >= 18:
            ethertype = struct.unpack(">H", packet[16:18])[0]
            eth_off = 18
        if ethertype == _ETHERTYPE_ARP:
            protocol_counts["ARP"] += 1
            continue
        if ethertype == _ETHERTYPE_IPV6:
            protocol_counts["IPv6"] += 1
            continue
        if ethertype != _ETHERTYPE_IPV4:
            protocol_counts["other"] += 1
            continue
        pkt = _parse_ipv4(packet, eth_off)
        if not pkt:
            continue
        proto_name = _PROTO_NAMES.get(pkt["proto"], f"proto-{pkt['proto']}")
        protocol_counts[proto_name] += 1
        talkers[(pkt["src"], pkt["dst"])] += 1
        if not _looks_private(pkt["dst"]):
            external_ips.add(pkt["dst"])
        if not _looks_private(pkt["src"]):
            external_ips.add(pkt["src"])

        if pkt["dport"] is not None:
            dest_ports_by_src[pkt["src"]].add(pkt["dport"])
        if pkt["proto"] == 6 and pkt["flags"] is not None:
            SYN, ACK = 0x02, 0x10
            if pkt["flags"] & SYN and not pkt["flags"] & ACK:
                syn_only[pkt["src"]] += 1

        port = pkt["dport"] if pkt["dport"] in _PLAINTEXT_PORTS else pkt["sport"]
        if port in _PLAINTEXT_PORTS and pkt["payload"]:
            line = _first_line(pkt["payload"])
            if line and any(k in line.upper() for k in ("USER ", "PASS ", "GET ", "POST ", "AUTH",
                                                         "LOGIN", "HELO", "MAIL FROM")):
                plaintext_hits.append({"service": _PLAINTEXT_PORTS[port], "src": pkt["src"],
                                       "dst": pkt["dst"], "line": clip(defang(line), 160)})
        if pkt["proto"] == 17 and (pkt["sport"] == 53 or pkt["dport"] == 53) and len(pkt["payload"]) > 12:
            name = _extract_dns_qname(pkt["payload"])
            if name:
                dns_queries.add(name)

    top_talkers = [{"src": s, "dst": d, "packets": c} for (s, d), c in talkers.most_common(10)]
    scanners = [{"src": src, "distinct_ports": len(ports)} for src, ports in dest_ports_by_src.items()
                if len(ports) >= 15]
    syn_scanners = [{"src": src, "syn_count": count} for src, count in syn_only.items() if count >= 20]

    return {
        "filename": filename, "packet_count": packet_count, "truncated": truncated,
        "protocol_counts": dict(protocol_counts), "top_talkers": top_talkers,
        "external_ips": sorted(external_ips)[:50], "plaintext_credentials": plaintext_hits[:30],
        "dns_queries": sorted(dns_queries)[:100], "port_scan_suspects": scanners,
        "syn_scan_suspects": syn_scanners,
    }


def _extract_dns_qname(payload: bytes) -> str | None:
    """Best-effort extraction of the first question name from a DNS message."""
    try:
        qdcount = struct.unpack(">H", payload[4:6])[0]
        if qdcount < 1:
            return None
        offset = 12
        labels = []
        while offset < len(payload):
            length = payload[offset]
            if length == 0:
                break
            if length & 0xC0:  # compression pointer — not expected in a question name
                return None
            offset += 1
            labels.append(payload[offset:offset + length].decode("ascii", errors="replace"))
            offset += length
        return ".".join(labels) if labels else None
    except (struct.error, IndexError):
        return None


def findings_from_pcap(data: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    host = data.get("filename", "capture.pcap")

    for hit in data.get("plaintext_credentials", []):
        out.append(make_finding(
            title=f"Plaintext {hit['service']} credentials or request seen on the wire",
            severity="high", category="network-capture", source="pcap_analyze",
            target=f"{hit['src']} -> {hit['dst']}", detail=hit["line"],
            recommendation=f"Replace {hit['service']} with its encrypted equivalent (SFTP/FTPS, SSH, HTTPS, "
                            "SMTP with STARTTLS) so credentials are never sent in clear text.",
            confidence="medium"))

    for s in data.get("port_scan_suspects", []):
        out.append(make_finding(
            title=f"{s['src']} contacted {s['distinct_ports']} distinct destination ports",
            severity="medium", category="network-capture", source="pcap_analyze", target=s["src"],
            detail="A single source touching many different ports in one capture is a common port-scan pattern.",
            recommendation="Confirm whether this was an authorized scan; if not, investigate the source host.",
            confidence="low"))

    for s in data.get("syn_scan_suspects", []):
        out.append(make_finding(
            title=f"{s['src']} sent {s['syn_count']} SYN packets with no completed handshake",
            severity="medium", category="network-capture", source="pcap_analyze", target=s["src"],
            detail="Many bare SYN packets (no ACK response used) match a SYN/stealth port-scan pattern.",
            recommendation="Confirm whether this was an authorized scan; if not, investigate the source host.",
            confidence="low"))

    if not out:
        out.append(make_finding(
            title=f"No suspicious patterns found in {host}", severity="info", category="network-capture",
            source="pcap_analyze", target=host,
            detail=f"{data.get('packet_count', 0)} packet(s) analyzed; no plaintext credentials or scan "
                    "patterns matched the current ruleset. This does not prove the traffic is benign.",
            confidence="low"))

    return number_findings(out, "N")
