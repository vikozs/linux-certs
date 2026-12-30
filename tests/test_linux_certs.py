import datetime as dt
import json
import os
import shutil
import socket
import stat
import subprocess
import time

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
    ('C = US, CN = "Example, Inc. Root CA"', "Example, Inc. Root CA"),
    ("O = Acme, CN = HTTP/web01", "HTTP/web01"),
    ("/O=Acme/CN=HTTP/web01/emailAddress=x", "HTTP/web01"),
    ("CN = \\C4\\8Drta", "\u010drta"),
    ('O = "Fake, CN = other", CN = real', "real"),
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
    facts, blocks, problems, done = lc.parse_scan(fixture("scan_host.txt"))
    assert done and problems == []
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


# --- the collector itself, run by bash on real files ------------------------

needs_openssl = pytest.mark.skipif(not shutil.which("openssl"), reason="no openssl")


def mint(path, cn, *extra, key=None):
    key = key or str(path) + ".key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key, "-out", str(path), "-days", "90",
                    "-subj", "/CN=" + cn, *extra],
                   check=True, capture_output=True)
    return path


def collect(roots, probe=False, ports=(), env=None, **kw):
    script = lc.build_scan_script([str(r) for r in roots], probe, ports, **kw)
    r = subprocess.run(["bash", "-s"], input=script, text=True,
                       capture_output=True, env={**os.environ, **(env or {})})
    assert r.returncode == 0, r.stderr
    return lc.host_record(Result("web01", ok=True, stdout=r.stdout),
                          lc._now(), 30)


@needs_openssl
def test_collector_reads_files_chains_and_odd_names(tmp_path):
    a = mint(tmp_path / "a b's.crt", "a.example")
    b = mint(tmp_path / "b.pem", "b.example")
    (tmp_path / "chain-bundle.crt").write_text(a.read_text() + b.read_text())
    os.symlink(a, tmp_path / "again.crt")            # same file, one row
    rec = collect([tmp_path])
    assert rec["complete"] and rec["problems"] == []
    assert sorted(c["cn"] for c in rec["certs"]) == [
        "a.example", "a.example", "b.example", "b.example"]
    assert all(c["keybits"] == 2048 and c["status"] == "valid"
               for c in rec["certs"])


@needs_openssl
def test_trust_store_is_skipped_only_in_the_default_roots(tmp_path):
    mint(tmp_path / "ca-bundle.crt", "ca.example")
    mint(tmp_path / "tls-ca-bundle.pem", "ca2.example")
    mint(tmp_path / "site-bundle.pem", "site.example")
    assert [c["cn"] for c in collect([tmp_path])["certs"]] == ["site.example"]
    assert len(collect([tmp_path], explicit=True)["certs"]) == 3


@needs_openssl
def test_broken_and_cut_off_blocks_are_reported(tmp_path):
    good = mint(tmp_path / "good.crt", "good.example").read_text()
    lines = good.splitlines()
    (tmp_path / "short.crt").write_text("\n".join(lines[:4] + lines[-1:]))
    (tmp_path / "cut.crt").write_text("\n".join(lines[:5]))
    (tmp_path / "mixed.crt").write_text("\n".join(lines[:5]) + "\n" + good)
    rec = collect([tmp_path])
    bad = sorted(os.path.basename(c["path"]) for c in rec["certs"] if c["error"])
    assert bad == ["cut.crt", "mixed.crt", "short.crt"]
    assert rec["counts"]["unknown"] == 3
    assert sum(c["cn"] == "good.example" for c in rec["certs"]) == 2


@needs_openssl
def test_named_root_file_missing_root_and_depth(tmp_path):
    f = mint(tmp_path / "server.txt", "file.example")
    deep = tmp_path / "1" / "2" / "3" / "4" / "5"
    deep.mkdir(parents=True)
    mint(deep / "deep.crt", "deep.example")
    rec = collect([f, tmp_path / "typo", tmp_path / "1"], explicit=True)
    assert [c["cn"] for c in rec["certs"]] == ["file.example"]
    why = {os.path.basename(p["path"]): p["reason"] for p in rec["problems"]}
    assert "does not exist" in why["typo"]
    assert "below level 4" in why["1"]
    rec = collect([tmp_path / "1"], explicit=True, max_depth=9)
    assert [c["cn"] for c in rec["certs"]] == ["deep.example"]
    assert rec["problems"] == []
    # a default directory that is not on this host is nothing to report
    assert collect([tmp_path / "typo"])["problems"] == []


@needs_openssl
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0,
                    reason="root can read everything")
def test_unreadable_file_and_directory_are_reported(tmp_path):
    f = mint(tmp_path / "x.crt", "x.example")
    d = tmp_path / "closed"
    d.mkdir()
    f.chmod(0)
    d.chmod(0)
    try:
        rec = collect([tmp_path])
    finally:
        d.chmod(0o700)
    assert {p["reason"] for p in rec["problems"]} == {
        "file cannot be read", "directory cannot be read"}


@needs_openssl
def test_pss_sha1_and_not_yet_valid(tmp_path):
    mint(tmp_path / "pss.crt", "pss.example", "-sha1", "-sigopt",
         "rsa_padding_mode:pss")
    rec = collect([tmp_path])
    assert rec["certs"][0]["sigalg"].lower() == "rsassapss-sha1"
    assert any("SHA-1" in w for w in rec["certs"][0]["weak"])
    block = {"notBefore": "Aug 12 17:40:54 2026 GMT",
             "notAfter": "Aug 12 17:40:54 2027 GMT"}
    assert lc.cert_record(block, NOW, 30)["status"] == "not_yet_valid"


@pytest.fixture
def tls_server(tmp_path):
    crt = mint(tmp_path / "srv.crt", "srv.example")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    p = subprocess.Popen(["openssl", "s_server", "-accept", "127.0.0.2:%d" % port,
                          "-cert", str(crt), "-key", str(crt) + ".key", "-quiet"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         stdin=subprocess.PIPE)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.2", port), 1).close()
            break
        except OSError:
            time.sleep(0.05)
    yield port
    p.kill()
    p.wait()


def fake_ss(tmp_path, *addrs):
    d = tmp_path / "bin"
    d.mkdir()
    rows = "".join("LISTEN 0 128 %s 0.0.0.0:*\\n" % a for a in addrs)
    (d / "ss").write_text("#!/bin/sh\nprintf '%s'\n" % rows)
    (d / "ss").chmod(0o755)
    return {"PATH": "%s:%s" % (d, os.environ["PATH"])}


@needs_openssl
@pytest.mark.skipif(not os.path.isdir("/proc/net"), reason="needs Linux loopback")
def test_port_probe_uses_the_address_the_service_listens_on(tmp_path, tls_server):
    env = fake_ss(tmp_path, "127.0.0.2:%d" % tls_server, "127.0.0.1:1")
    rec = collect([], probe=True, ports=[tls_server, 1, 2], env=env)
    assert [(c["cn"], c["path"], c["source"]) for c in rec["certs"]] == [
        ("srv.example", "port:127.0.0.2:%d" % tls_server, "probe")]
    # listening but no certificate: said so. Port 2 does not listen: silent.
    assert [p["path"] for p in rec["problems"]] == ["port:127.0.0.1:1"]


# --- failures are visible ---------------------------------------------------

def test_interrupted_collection_is_not_complete():
    body = fixture("scan_host.txt").replace("===END===", "")
    rec = lc.host_record(Result("h", ok=True, stdout=body), NOW, 30)
    assert not rec["complete"] and "interrupted" in rec["error"]
    assert rec["counts"]["total"] == 4
    rec = lc.host_record(Result("h", ok=False, stdout=body, error="timed out"), NOW, 30)
    assert rec["reachable"] and "timed out" in rec["error"]
    assert not lc.host_record(Result("h", ok=True, stdout=""), NOW, 30)["reachable"]


def test_report_names_listed_hosts_and_survives_control_characters(tmp_path):
    from openpyxl import load_workbook
    body = fixture("scan_host.txt").replace("hostname=vm", "hostname=")
    body = body.replace("CN = good.hostname.loc", "CN = go\x1b[2Jod\x01")
    recs = [lc.host_record(Result("web01", ok=True, stdout=body), NOW, 30),
            lc.host_record(Result("dead", ok=False, error="time\x07out"), NOW, 30)]
    out = tmp_path / "r.xlsx"
    lc.write_report(str(out), lc.build_inventory(recs, 30))
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    wb = load_workbook(str(out))
    assert {r[0] for r in wb["Summary"].iter_rows(min_row=2, values_only=True)} == {
        "web01", "dead"}
    assert all(r[0] == "web01" for r in
               wb["Certificates"].iter_rows(min_row=2, values_only=True))


def test_say_defuses_terminal_escapes(capsys):
    lc.say("host \x1b[2J ok")
    assert "\x1b" not in capsys.readouterr().err


def fake_ssh(tmp_path, monkeypatch, body):
    d = tmp_path / "sshbin"
    d.mkdir()
    (d / "ssh").write_text("#!/bin/bash\n" + body)
    (d / "ssh").chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (d, os.environ["PATH"]))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "hosts").write_text("web01\n")


@needs_openssl
def test_exit_codes(tmp_path, monkeypatch, capsys):
    fake_ssh(tmp_path, monkeypatch, 'exec bash -s\n')
    certs = tmp_path / "certs"
    certs.mkdir()
    mint(certs / "x.crt", "x.example")
    assert lc.main(["scan", "-H", "hosts", "--root", str(certs)]) == 0
    assert stat.S_IMODE(os.stat("cert_inventory.json").st_mode) == 0o600
    assert lc.main(["report", "--inventory", "cert_inventory.json"]) == 0
    fake = tmp_path / "sshbin" / "ssh"
    fake.write_text("#!/bin/sh\necho 'Warning: Permanently added x' >&2\n"
                    "echo 'web01: Permission denied (publickey).' >&2\nexit 255\n")
    assert lc.main(["scan", "-H", "hosts"]) == 3
    assert "Permission denied" in capsys.readouterr().err
    assert lc.main(["scan", "-H", "missing"]) == 2
    assert lc.main(["report", "--inventory", "missing"]) == 2
    (tmp_path / "odd.json").write_text(json.dumps({"schema": lc.INVENTORY_SCHEMA}))
    assert lc.main(["report", "--inventory", "odd.json"]) == 2


# --- shared helpers ---------------------------------------------------------

def test_host_list_ipv6_and_refused_names(tmp_path):
    import ssh_exec
    p = tmp_path / "h"
    p.write_text("[fd00::1]:2222\nroot@fd00::2\nweb:22 # note\n-oProxyCommand=x\n")
    hosts = ssh_exec.parse_hosts(str(p))
    assert [(h["target"], h["user"], h["port"]) for h in hosts[:3]] == [
        ("fd00::1", None, "2222"), ("fd00::2", "root", None), ("web", None, "22")]
    assert ssh_exec.host_label(hosts[0]) == "[fd00::1]:2222"
    res = ssh_exec.run_one(hosts[3], "true", ssh_exec.SSHConfig(user="u"))
    assert not res.ok and "refused" in res.error


def test_caller_ssh_options_come_first():
    import ssh_exec
    cmd = ssh_exec._base_cmd({"target": "h"}, ssh_exec.SSHConfig(
        ssh_opts=["ConnectTimeout=30"]))
    assert cmd[1:3] == ["-o", "ConnectTimeout=30"]


def test_verify_sees_formulas_with_attributes(tmp_path):
    import zipfile
    import xlsx_safe
    p = tmp_path / "f.xlsx"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("xl/worksheets/sheet1.xml", '<c><f t="array" ref="A1">1</f></c>')
    assert xlsx_safe.verify(str(p)) == {"xl/worksheets/sheet1.xml": 1}
