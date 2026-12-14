import json
import sys
from pathlib import Path

from analysis import cve_matcher

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import import_nvd  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "nvd_sample.json"


def test_convert_keeps_known_products_and_skips_rejected():
    result = import_nvd.convert([json.loads(FIXTURE.read_text())])
    by_id = {e["id"]: e for e in result["entries"]}
    assert set(by_id) == {"CVE-2099-0001", "CVE-2099-0003"}
    ssh = by_id["CVE-2099-0001"]
    assert ssh["product"] == "openssh" and ssh["cvss"] == 8.1
    assert ssh["ranges"] == [{"introduced": "7.0", "fixed": "9.9"}]
    assert ssh["fixed_in"] == "9.9 or later"
    assert by_id["CVE-2099-0003"]["ranges"] == [{"introduced": "3.0.99", "last_affected": "3.0.99"}]


def test_cli_and_matcher_use_imported_data(tmp_path, monkeypatch):
    out = tmp_path / "nvd.json"
    assert import_nvd.main([str(FIXTURE), "--out", str(out)]) == 0
    monkeypatch.setenv("CVE_NVD_PATH", str(out))
    db = cve_matcher.load_db()
    assert "nvd-import" in db["version"] and any(e["id"] == "CVE-2099-0001" for e in db["entries"])
    scan = "Nmap scan report for 10.50.0.12\nPORT STATE SERVICE VERSION\n22/tcp open ssh OpenSSH 8.0p1 Ubuntu\n"
    ids = {f["cve"] for f in cve_matcher.assess_scan(scan, db)["findings"] if f["cve"]}
    assert "CVE-2099-0001" in ids
    fixed = scan.replace("8.0p1", "9.9p1")
    assert "CVE-2099-0001" not in {f["cve"] for f in cve_matcher.assess_scan(fixed, db)["findings"]}


def test_curated_entry_wins_and_bad_file_is_survivable(tmp_path, monkeypatch):
    dup = {"version": "x", "entries": [{"id": "CVE-2011-2523", "product": "vsftpd", "summary": "other",
                                         "cvss": 1.0, "ranges": [{"introduced": "1", "fixed": "2"}], "fixed_in": "?"}]}
    path = tmp_path / "n.json"
    path.write_text(json.dumps(dup))
    monkeypatch.setenv("CVE_NVD_PATH", str(path))
    entries = [e for e in cve_matcher.load_db()["entries"] if e["id"] == "CVE-2011-2523"]
    assert len(entries) == 1 and entries[0]["summary"] != "other"
    path.write_text("{broken")
    assert cve_matcher.load_db()["skipped_entries"] >= 1
