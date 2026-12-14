import json

import pytest

from analysis.cve_matcher import assess_scan, compare_assessments, load_db
from analysis.scan_parser import identify_product, parse_nmap
from analysis.versions import compare, in_range, parse_version

SCAN = """Starting Nmap 7.94 ( https://nmap.org ) at 2026-12-13 20:00 UTC
Nmap scan report for lab-webapp (10.50.0.12)
Host is up (0.00012s latency).

PORT     STATE  SERVICE VERSION
21/tcp   open   ftp     vsftpd 2.3.4
22/tcp   open   ssh     OpenSSH 9.7p1 Ubuntu 7ubuntu4.1 (Ubuntu Linux; protocol 2.0)
80/tcp   open   http    Apache httpd 2.4.51 ((Unix))
8080/tcp open   http    Werkzeug httpd 3.0.1 (Python 3.11.5)
9999/tcp closed abyss

Nmap done: 1 IP address (1 host up) scanned in 6.55 seconds
"""


@pytest.mark.parametrize(
    "older, newer",
    [
        ("8.5p1", "9.8p1"), ("1.0.1f", "1.0.1g"), ("1.1.1zc", "1.1.1zd"),
        ("2.4.49", "2.4.50"), ("1.3.5rc1", "1.3.5"), ("1.3.5", "1.3.5a"),
        ("9.9", "9.10"), ("4.9.3", "4.10"),
    ],
)
def test_version_ordering(older, newer):
    assert compare(older, newer) == -1
    assert compare(newer, older) == 1


def test_missing_trailing_parts_count_as_zero():
    assert compare("2.4", "2.4.0") == 0
    assert parse_version("8.5p1") == (8, 5, 1)


def test_unparseable_version_raises():
    with pytest.raises(ValueError):
        parse_version("???")


def test_range_is_inclusive_at_the_start_and_exclusive_at_the_fix():
    assert in_range("9.7p1", "8.5p1", "9.8p1") is True
    assert in_range("8.5p1", "8.5p1", "9.8p1") is True
    assert in_range("9.8p1", "8.5p1", "9.8p1") is False
    assert in_range("8.4p1", "8.5p1", "9.8p1") is False
    assert in_range("2.3.4", "2.3.4", None, "2.3.4") is True
    assert in_range("2.3.5", "2.3.4", None, "2.3.4") is False
    assert in_range("0.1", "0", "7.8") is True


def test_parser_reads_hosts_and_services():
    scan = parse_nmap(SCAN)

    assert scan["scanner"] == "Nmap 7.94"
    host = scan["hosts"][0]
    assert host["address"] == "10.50.0.12" and host["hostname"] == "lab-webapp"
    ports = {p["port"]: p for p in host["ports"]}
    assert ports[22]["product"] == "openssh" and ports[22]["version"] == "9.7p1"
    assert ports[8080]["product"] == "werkzeug" and ports[8080]["version"] == "3.0.1"
    assert ports[9999]["state"] == "closed"


def test_parser_tolerates_garbage():
    assert parse_nmap("")["hosts"] == []
    assert parse_nmap("\x00\x01 random \n\n###")["hosts"] == []
    assert parse_nmap("ERROR: nmap exited 1")["hosts"] == []


def test_parser_collects_cves_from_script_output():
    text = (
        "Nmap scan report for 10.50.0.12\n"
        "PORT STATE SERVICE VERSION\n"
        "80/tcp open http Apache httpd 2.4.51\n"
        "| http-vuln: \n|   CVE-2017-5638 looks vulnerable\n|_  CVE-2017-5638 again\n"
    )
    assert parse_nmap(text)["hosts"][0]["script_cves"] == ["CVE-2017-5638"]


def test_identify_product_handles_unknown_banners():
    assert identify_product("nginx 1.18.0 (Ubuntu)") == ("nginx", "1.18.0")
    assert identify_product("Some custom daemon") == (None, None)
    assert identify_product("") == (None, None)


def test_matcher_finds_known_vulnerable_versions_only():
    result = assess_scan(SCAN)
    titles = " | ".join(f["title"] for f in result["findings"])

    assert "CVE-2011-2523" in titles            # vsftpd 2.3.4 backdoor
    assert "CVE-2024-6387" in titles            # OpenSSH 9.7p1 is below 9.8p1
    assert "CVE-2024-34069" in titles           # Werkzeug 3.0.1 is below 3.0.3
    assert "CVE-2021-41773" not in titles       # Apache 2.4.51 is fixed
    assert "CVE-2021-42013" not in titles
    assert all(f["confidence"] != "high" for f in result["findings"] if f["cve"])


def test_findings_are_sorted_most_severe_first_and_closed_ports_ignored():
    result = assess_scan(SCAN)
    order = ["critical", "high", "medium", "low", "info"]
    ranks = [order.index(f["severity"]) for f in result["findings"]]

    assert ranks == sorted(ranks)
    assert all("9999" not in s["target"] for s in result["services"])


def test_matcher_reports_exposed_cleartext_services():
    text = "Nmap scan report for 10.50.0.12\nPORT STATE SERVICE VERSION\n23/tcp open telnet Linux telnetd\n"
    findings = assess_scan(text)["findings"]

    assert findings[0]["category"] == "exposure"
    assert findings[0]["severity"] == "high"


def test_script_reported_cve_without_local_data_is_still_listed():
    text = (
        "Nmap scan report for 10.50.0.12\nPORT STATE SERVICE VERSION\n"
        "80/tcp open http something\n| vuln: CVE-2099-12345\n"
    )
    finding = assess_scan(text)["findings"][0]

    assert finding["cve"] == "CVE-2099-12345"
    assert "nvd.nist.gov" in finding["references"][0]


def test_nothing_found_gives_an_empty_list():
    text = "Nmap scan report for 10.50.0.12\nPORT STATE SERVICE VERSION\n8080/tcp open http Werkzeug httpd 3.1.3\n"
    assert assess_scan(text)["findings"] == []


def test_db_loader_skips_malformed_entries(tmp_path):
    path = tmp_path / "db.json"
    path.write_text(json.dumps({"version": "t", "entries": [
        {"id": "CVE-2020-0001", "product": "x", "ranges": [{"fixed": "2"}], "summary": "s",
         "fixed_in": "2", "references": []},
        {"id": "not-a-cve", "product": "x", "ranges": [{"fixed": "2"}]},
        {"id": "CVE-2020-0002", "product": "x", "ranges": []},
        {"id": "CVE-2020-0003"},
    ]}))

    db = load_db(path)

    assert [e["id"] for e in db["entries"]] == ["CVE-2020-0001"]
    assert db["skipped_entries"] == 3


def test_shipped_cve_data_is_valid():
    db = load_db()
    assert db["skipped_entries"] == 0
    assert len(db["entries"]) >= 10


def test_before_after_comparison():
    before = assess_scan(SCAN)
    fixed = SCAN.replace("vsftpd 2.3.4", "vsftpd 3.0.5")
    after = assess_scan(fixed)

    diff = compare_assessments(before, after)

    assert any("CVE-2011-2523" in f["title"] for f in diff["resolved"])
    assert any("CVE-2024-6387" in f["title"] for f in diff["still_open"])
    assert diff["new"] == []
