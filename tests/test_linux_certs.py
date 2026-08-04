import datetime as dt
import json
import os

import pytest

import linux_certs as lc
from ssh_exec import Result

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
# Pinned clock near when the fixture certs were minted, so days_left is stable.
NOW = dt.datetime(2026, 7, 31, 17, 45, 0, tzinfo=dt.timezone.utc)


def fixture(name):
    with open(os.path.join(FIX, name)) as fh:
        return fh.read()


# --- date parsing -----------------------------------------------------------

def test_parse_openssl_date_double_space_day():
    d = lc.parse_openssl_date("Sep  4 17:40:54 2027 GMT")
    assert (d.year, d.month, d.day) == (2027, 9, 4)
    assert d.tzinfo is not None


def test_parse_openssl_date_two_digit_day():
    d = lc.parse_openssl_date("Aug 12 17:40:54 2026 GMT")
    assert (d.month, d.day) == (8, 12)


# --- CN extraction ----------------------------------------------------------

@pytest.mark.parametrize("dn,cn", [
    ("subject=CN = good.example", "good.example"),
    ("CN=old.example", "old.example"),
    ("/C=US/O=Acme/CN=leaf.example", "leaf.example"),
    ("O = NoCommonName", "O = NoCommonName"),
])
def test_extract_cn(dn, cn):
    assert lc.extract_cn(dn) == cn


# --- weak material ----------------------------------------------------------

def test_weak_reasons_rsa_small():
    assert lc.weak_reasons("rsaEncryption", 1024, "sha256WithRSAEncryption")


def test_weak_reasons_sha1():
    r = lc.weak_reasons("rsaEncryption", 2048, "sha1WithRSAEncryption")
    assert any("SHA-1" in x for x in r)


def test_weak_reasons_md5():
    r = lc.weak_reasons("rsaEncryption", 2048, "md5WithRSAEncryption")
    assert any("MD5" in x for x in r)


def test_weak_reasons_clean():
    assert lc.weak_reasons("rsaEncryption", 2048, "sha256WithRSAEncryption") == []


# --- classify ---------------------------------------------------------------

def test_classify_boundaries():
    assert lc.classify(-1, 30) == "expired"
    assert lc.classify(0, 30) == "expiring"
    assert lc.classify(29, 30) == "expiring"
    assert lc.classify(30, 30) == "valid"
    assert lc.classify(None, 30) == "unknown"


# --- parse_scan against the REAL collector output ---------------------------

def test_parse_scan_finds_four_certs_bundle_excluded():
    facts, blocks = lc.parse_scan(fixture("scan_host.txt"))
    assert facts["openssl"] == "1"
    assert len(blocks) == 4              # ca-bundle.crt was skipped by the scanner
    paths = {b["path"] for b in blocks}
    assert not any("ca-bundle" in p for p in paths)


# --- host_record end to end -------------------------------------------------

def test_host_record_statuses_and_counts():
    res = Result("host1", ok=True, stdout=fixture("scan_host.txt"))
    rec = lc.host_record(res, NOW, warn_days=30)
    assert rec["reachable"] is True
    assert rec["counts"]["total"] == 4
    assert rec["counts"]["expired"] == 1
    assert rec["counts"]["expiring"] == 1
    assert rec["counts"]["weak"] == 1
    by_cn = {c["cn"]: c for c in rec["certs"]}
    assert by_cn["expired.hostname.loc"]["status"] == "expired"
    assert by_cn["expired.hostname.loc"]["days_left"] < 0
    assert by_cn["expiring.hostname.loc"]["status"] == "expiring"
    assert 0 <= by_cn["expiring.hostname.loc"]["days_left"] < 30
    assert by_cn["good.hostname.loc"]["status"] == "valid"
    assert by_cn["good.hostname.loc"]["days_left"] > 300
    assert by_cn["weak.hostname.loc"]["weak"]  # 1024-bit RSA flagged


def test_host_record_sorted_soonest_first():
    rec = lc.host_record(Result("h", ok=True, stdout=fixture("scan_host.txt")),
                         NOW, 30)
    days = [c["days_left"] for c in rec["certs"]]
    assert days == sorted(days)


def test_host_record_unreachable():
    rec = lc.host_record(Result("dead", ok=False, error="timeout"), NOW, 30)
    assert rec["reachable"] is False
    assert rec["counts"]["total"] == 0


def test_host_record_flags_missing_openssl():
    body = "===FACTS===\nhostname=h\nopenssl=0\n===END===\n"
    rec = lc.host_record(Result("h", ok=True, stdout=body), NOW, 30)
    assert "openssl" in rec["error"]


# --- inventory --------------------------------------------------------------

def test_build_inventory_summary():
    recs = [lc.host_record(Result("h1", ok=True, stdout=fixture("scan_host.txt")),
                           NOW, 30),
            lc.host_record(Result("dead", ok=False, error="timeout"), NOW, 30)]
    inv = lc.build_inventory(recs, warn_days=30)
    s = inv["summary"]
    assert s["hosts_total"] == 2 and s["hosts_reachable"] == 1
    assert s["certs_total"] == 4
    assert s["certs_expired"] == 1 and s["certs_expiring"] == 1
    assert s["certs_weak"] == 1
    assert inv["schema"] == lc.INVENTORY_SCHEMA


def test_inventory_roundtrip(tmp_path):
    recs = [lc.host_record(Result("h1", ok=True, stdout=fixture("scan_host.txt")),
                           NOW, 30)]
    inv = lc.build_inventory(recs, 30)
    p = tmp_path / "inv.json"
    lc.write_inventory(str(p), inv)
    assert lc.load_inventory(str(p))["summary"]["certs_total"] == 4


def test_load_inventory_rejects_wrong_schema(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"schema": "nope"}))
    with pytest.raises(ValueError):
        lc.load_inventory(str(p))


# --- report -----------------------------------------------------------------

def test_write_report_is_formula_clean(tmp_path):
    from xlsx_safe import verify
    recs = [lc.host_record(Result("h1", ok=True, stdout=fixture("scan_host.txt")),
                           NOW, 30),
            lc.host_record(Result("dead", ok=False, error="timeout"), NOW, 30)]
    inv = lc.build_inventory(recs, 30)
    out = tmp_path / "r.xlsx"
    lc.write_report(str(out), inv)
    assert verify(str(out)) == {}
    from openpyxl import load_workbook
    names = load_workbook(str(out)).sheetnames
    for s in ("Summary", "Certificates", "Expiring Soon", "Weak Material",
              "Errors", "About"):
        assert s in names


def test_report_neutralizes_formula_injection(tmp_path):
    from xlsx_safe import verify
    body = ("===FACTS===\nhostname=h\nopenssl=1\n===CERT===\nsource=file\n"
            "path=/etc/x.crt\nsubject=CN = =cmd|'/C calc'!A1\nissuer=CN = ca\n"
            "serial=AB\nnotBefore=Jan  1 00:00:00 2026 GMT\n"
            "notAfter=Jan  1 00:00:00 2030 GMT\nkeyalg=rsaEncryption\n"
            "keybits=2048\nsigalg=sha256WithRSAEncryption\n===END===\n")
    inv = lc.build_inventory([lc.host_record(Result("h", ok=True, stdout=body),
                                             NOW, 30)], 30)
    out = tmp_path / "r.xlsx"
    lc.write_report(str(out), inv)
    assert verify(str(out)) == {}


# --- script builder ---------------------------------------------------------

def test_scan_script_valid_bash_and_probe_toggle():
    import subprocess
    s1 = lc.build_scan_script(["/etc/pki/tls/certs"], False, [])
    assert "s_client" not in s1
    s2 = lc.build_scan_script(["/etc/pki/tls/certs"], True, [443, 8443])
    assert "s_client" in s2 and "443" in s2
    for s in (s1, s2):
        r = subprocess.run(["bash", "-n"], input=s, text=True,
                           capture_output=True)
        assert r.returncode == 0, r.stderr
