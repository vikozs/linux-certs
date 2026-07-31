#!/usr/bin/env python3
"""
linux_certs.py — fleet-wide TLS/PKI certificate expiry scanner for RHEL 9.

Fifth tool in the family (linux-audit, linux-harden, linux-diskspace,
linux-patch). Reuses ssh_exec.py (transport) and xlsx_safe.py (Excel safety).

Report-only. It finds certificates and reports how long they have left. It
never renews, reissues, or writes anything to a target. Renewal is CA-specific
and out of scope.

Two things it looks at:

    files    certs under a set of roots (default: RHEL service/leaf cert dirs).
             Trust-store bundles (ca-bundle*) are skipped so the report is leaf
             and service certs, not 130 rows of shipped CAs. Point --root at a
             bundle dir if you want those too.

    ports    (opt-in, --probe-ports) local listening TLS sockets, probed on
             loopback only with openssl s_client.

Output is a formatted Excel report and a JSON inventory.

Certificate parsing happens on the target with openssl (guaranteed on RHEL),
so this side only parses simple key=value records.
"""

import argparse
import datetime as _dt
import json
import re
import sys

from ssh_exec import SSHConfig, parse_hosts, run_fleet

__version__ = "1.0.0"
BUILD = "2026-07-31.initial"

INVENTORY_SCHEMA = "linux-certs.inventory"
SCHEMA_VERSION = "1.0"

DEFAULT_ROOTS = [
    "/etc/pki/tls/certs", "/etc/pki/httpd", "/etc/httpd",
    "/etc/nginx", "/etc/pki/nginx", "/etc/postfix",
    "/etc/dovecot", "/etc/pki/dovecot", "/etc/pki/ipa", "/etc/ssl/certs",
]

# Curated TLS ports; probed only if actually listening.
DEFAULT_TLS_PORTS = [443, 465, 563, 636, 853, 989, 990, 993, 995,
                     1443, 2376, 3269, 4443, 5061, 5671, 6443, 8443, 9443]

WARN_DAYS_DEFAULT = 30


# ---------------------------------------------------------------------------
# Remote collector
# ---------------------------------------------------------------------------

def build_scan_script(roots, probe, ports):
    root_list = " ".join(_shquote(r) for r in roots)
    port_list = " ".join(str(int(p)) for p in ports)
    probe_block = ""
    if probe:
        probe_block = r"""
for P in __PORTS__; do
  ss -H -lnt 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$P$" || continue
  pem="$(timeout 5 openssl s_client -connect 127.0.0.1:$P -servername localhost </dev/null 2>/dev/null | openssl x509 -outform pem 2>/dev/null)"
  [ -n "$pem" ] && printf '%s\n' "$pem" | emit_cert probe "port:$P"
done
""".replace("__PORTS__", port_list)

    tmpl = r"""
set -u
have_openssl=1; command -v openssl >/dev/null 2>&1 || have_openssl=0

emit_cert() {  # $1=source label, $2=path label ; PEM cert on stdin
  src="$1"; lbl="$2"; pem="$(cat)"
  [ -z "$pem" ] && return 0
  base="$(printf '%s\n' "$pem" | openssl x509 -noout -subject -issuer -serial -startdate -enddate 2>/dev/null)" || return 0
  [ -z "$base" ] && return 0
  text="$(printf '%s\n' "$pem" | openssl x509 -noout -text 2>/dev/null)"
  keybits="$(printf '%s\n' "$text" | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p' | head -1)"
  keyalg="$(printf '%s\n' "$text" | sed -n 's/.*Public Key Algorithm: //p' | head -1)"
  sigalg="$(printf '%s\n' "$text" | awk '/Signature Algorithm/{print $3; exit}')"
  echo "===CERT==="
  echo "source=$src"
  echo "path=$lbl"
  printf '%s\n' "$base"
  echo "keyalg=$keyalg"
  echo "keybits=$keybits"
  echo "sigalg=$sigalg"
}

process_file() {
  f="$1"; bn="$(basename "$f")"
  case "$bn" in
    ca-bundle*|tls-ca-bundle*|*-bundle.crt|*-bundle.pem) return 0 ;;
  esac
  inblk=0; block=""
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      *"-----BEGIN CERTIFICATE-----"*) inblk=1; block="$line" ;;
      *"-----END CERTIFICATE-----"*)
        block="$block
$line"
        printf '%s\n' "$block" | emit_cert file "$f"
        inblk=0; block="" ;;
      *) [ "$inblk" = 1 ] && block="$block
$line" ;;
    esac
  done < "$f"
}

echo "===FACTS==="
echo "hostname=$(hostname -f 2>/dev/null || hostname)"
echo "distro=$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || echo unknown)"
echo "openssl=$have_openssl"

if [ "$have_openssl" = 1 ]; then
  for R in __ROOTS__; do
    [ -d "$R" ] || continue
    find -L "$R" -maxdepth 4 -type f \( -name '*.crt' -o -name '*.pem' -o -name '*.cer' -o -name '*.cert' \) 2>/dev/null
  done | while IFS= read -r p; do readlink -f "$p" 2>/dev/null || echo "$p"; done | sort -u | while IFS= read -r f; do
    process_file "$f"
  done
__PROBE__
fi
echo "===END==="
"""
    return tmpl.replace("__ROOTS__", root_list).replace("__PROBE__", probe_block)


def _shquote(s):
    if re.fullmatch(r"[A-Za-z0-9._+:@%/-]+", s or ""):
        return s
    return "'" + str(s).replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# Parsers (pure)
# ---------------------------------------------------------------------------

def parse_scan(stdout):
    """Split collector output into facts + a list of cert blocks."""
    facts = {}
    certs = []
    cur = None          # None | "FACTS" | dict (a cert block)
    for line in stdout.splitlines():
        s = line.strip()
        if s == "===FACTS===":
            cur = "FACTS"
            continue
        if s == "===CERT===":
            cur = {}
            certs.append(cur)
            continue
        if s == "===END===":
            cur = None
            continue
        if cur == "FACTS":
            if "=" in line:
                k, v = line.split("=", 1)
                facts[k.strip()] = v.strip()
        elif isinstance(cur, dict):
            if "=" in line:
                k, v = line.split("=", 1)
                cur[k.strip()] = v.strip()
    return facts, certs


def parse_openssl_date(s):
    """Parse openssl's fixed date format, e.g. 'Jan  1 00:00:00 2027 GMT'."""
    s = (s or "").strip()
    if s.upper().endswith("GMT"):
        s = s[:-3].strip()
    s = re.sub(r"\s+", " ", s)
    dt = _dt.datetime.strptime(s, "%b %d %H:%M:%S %Y")
    return dt.replace(tzinfo=_dt.timezone.utc)


_CN = re.compile(r"CN\s*=\s*([^,/]+)")


def extract_cn(dn):
    m = _CN.search(dn or "")
    return m.group(1).strip() if m else (dn or "").strip()


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def weak_reasons(keyalg, keybits, sigalg):
    out = []
    alg = (keyalg or "").lower()
    sig = (sigalg or "").lower()
    if "rsa" in alg and keybits is not None and keybits < 2048:
        out.append("RSA key %d bit (<2048)" % keybits)
    if "dsa" in alg and keybits is not None and keybits < 2048:
        out.append("DSA key %d bit (<2048)" % keybits)
    if "sha1" in sig or "-sha1" in sig or sig.startswith("sha1"):
        out.append("SHA-1 signature")
    if "md5" in sig:
        out.append("MD5 signature")
    return out


def classify(days_left, warn_days):
    if days_left is None:
        return "unknown"
    if days_left < 0:
        return "expired"
    if days_left < warn_days:
        return "expiring"
    return "valid"


def cert_record(block, now, warn_days):
    subject = block.get("subject", "")
    issuer = block.get("issuer", "")
    keybits = _int(block.get("keybits"))
    keyalg = block.get("keyalg", "")
    sigalg = block.get("sigalg", "")
    rec = {
        "source": block.get("source", "file"),
        "path": block.get("path", ""),
        "subject": subject,
        "cn": extract_cn(subject),
        "issuer": issuer,
        "issuer_cn": extract_cn(issuer),
        "serial": block.get("serial", "").replace("serial=", ""),
        "keyalg": keyalg,
        "keybits": keybits,
        "sigalg": sigalg,
        "not_before": None,
        "not_after": None,
        "days_left": None,
        "status": "unknown",
        "weak": weak_reasons(keyalg, keybits, sigalg),
    }
    try:
        rec["not_before"] = parse_openssl_date(block.get("notBefore")).isoformat()
    except (ValueError, TypeError):
        pass
    try:
        na = parse_openssl_date(block.get("notAfter"))
        rec["not_after"] = na.isoformat()
        rec["days_left"] = (na - now).days
    except (ValueError, TypeError):
        pass
    rec["status"] = classify(rec["days_left"], warn_days)
    return rec


def host_record(res, now, warn_days):
    if not res.ok:
        return {"host": res.host, "reachable": False, "error": res.error,
                "facts": {}, "certs": [],
                "counts": {"total": 0, "expired": 0, "expiring": 0, "weak": 0}}
    facts, blocks = parse_scan(res.stdout)
    certs = [cert_record(b, now, warn_days) for b in blocks]
    counts = {
        "total": len(certs),
        "expired": sum(1 for c in certs if c["status"] == "expired"),
        "expiring": sum(1 for c in certs if c["status"] == "expiring"),
        "weak": sum(1 for c in certs if c["weak"]),
    }
    certs.sort(key=lambda c: (c["days_left"] if c["days_left"] is not None else 1 << 30))
    return {
        "host": res.host,
        "hostname": facts.get("hostname", res.host),
        "reachable": True,
        "error": None if facts.get("openssl") == "1" else "openssl not found on host",
        "facts": facts,
        "certs": certs,
        "counts": counts,
    }


# ---------------------------------------------------------------------------
# Inventory assembly / IO
# ---------------------------------------------------------------------------

def _now():
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


def build_inventory(records, warn_days):
    ok = [r for r in records if r["reachable"]]
    return {
        "schema": INVENTORY_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated": _now().isoformat(),
        "generator": {"tool": "linux-certs", "version": __version__, "build": BUILD},
        "options": {"warn_days": warn_days},
        "summary": {
            "hosts_total": len(records),
            "hosts_reachable": len(ok),
            "hosts_failed": len(records) - len(ok),
            "certs_total": sum(r["counts"]["total"] for r in ok),
            "certs_expired": sum(r["counts"]["expired"] for r in ok),
            "certs_expiring": sum(r["counts"]["expiring"] for r in ok),
            "certs_weak": sum(r["counts"]["weak"] for r in ok),
        },
        "hosts": records,
    }


def write_inventory(path, inv):
    with open(path, "w") as fh:
        json.dump(inv, fh, indent=2)
        fh.write("\n")


def load_inventory(path):
    try:
        with open(path) as fh:
            inv = json.load(fh)
    except json.JSONDecodeError as e:
        raise ValueError("%s is not valid JSON: %s" % (path, e))
    if not isinstance(inv, dict) or inv.get("schema") != INVENTORY_SCHEMA:
        raise ValueError("not a %s file: %s" % (INVENTORY_SCHEMA, path))
    return inv


# ---------------------------------------------------------------------------
# Excel report
# ---------------------------------------------------------------------------

NAVY = "1F3864"
HIGH = "C00000"
MED = "ED7D31"
LOW = "FFC000"
GOOD = "70AD47"

STATUS_FILL = {
    "expired": (HIGH, "FFFFFF"),
    "expiring": (LOW, "000000"),
    "unknown": (MED, "FFFFFF"),
}


def write_report(path, inv):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from xlsx_safe import guard, safe_sheet_name, sweep, verify

    wb = Workbook()
    used = set()

    def sheet(title):
        return wb.create_sheet(safe_sheet_name(title, used))

    def header(ws, cols):
        ws.append(cols)
        for c in ws[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = PatternFill("solid", fgColor=NAVY)
            c.alignment = Alignment(vertical="top", wrap_text=True)
        ws.freeze_panes = "A2"

    def paint_status(ws, col, status):
        if status in STATUS_FILL:
            fill, font = STATUS_FILL[status]
            cell = ws.cell(ws.max_row, col)
            cell.fill = PatternFill("solid", fgColor=fill)
            cell.font = Font(color=font)

    hosts = inv["hosts"]
    ok = [h for h in hosts if h["reachable"]]

    ws = wb.active
    ws.title = safe_sheet_name("Summary", used)
    header(ws, ["Host", "Distro", "Certs", "Expired", "Expiring", "Weak"])
    for h in sorted(ok, key=lambda x: (-x["counts"]["expired"], -x["counts"]["expiring"])):
        ws.append([h["hostname"], h["facts"].get("distro", ""),
                   h["counts"]["total"], h["counts"]["expired"],
                   h["counts"]["expiring"], h["counts"]["weak"]])
        for c in ws[ws.max_row]:
            guard(c)
        if h["counts"]["expired"]:
            paint_status(ws, 4, "expired")
        if h["counts"]["expiring"]:
            paint_status(ws, 5, "expiring")

    ws = sheet("Certificates")
    header(ws, ["Host", "Common Name", "Source/Path", "Issuer", "Not After",
                "Days Left", "Status", "Key", "Sig"])
    for h in ok:
        for c in h["certs"]:
            ws.append([h["hostname"], c["cn"], c["path"], c["issuer_cn"],
                       (c["not_after"] or "")[:10], c["days_left"],
                       c["status"], _keydesc(c), c["sigalg"]])
            for cell in ws[ws.max_row]:
                guard(cell)
            paint_status(ws, 7, c["status"])

    ws = sheet("Expiring Soon")
    header(ws, ["Host", "Common Name", "Not After", "Days Left", "Source/Path"])
    rows = []
    for h in ok:
        for c in h["certs"]:
            if c["status"] in ("expired", "expiring"):
                rows.append((c["days_left"] if c["days_left"] is not None else 0,
                             [h["hostname"], c["cn"], (c["not_after"] or "")[:10],
                              c["days_left"], c["path"]], c["status"]))
    for _, row, status in sorted(rows, key=lambda r: r[0]):
        ws.append(row)
        for cell in ws[ws.max_row]:
            guard(cell)
        paint_status(ws, 4, status)

    ws = sheet("Weak Material")
    header(ws, ["Host", "Common Name", "Source/Path", "Issue"])
    for h in ok:
        for c in h["certs"]:
            if c["weak"]:
                ws.append([h["hostname"], c["cn"], c["path"], "; ".join(c["weak"])])
                for cell in ws[ws.max_row]:
                    guard(cell)

    ws = sheet("Errors")
    header(ws, ["Host", "Error"])
    for h in hosts:
        if not h["reachable"] or h.get("error"):
            ws.append([h["host"], h.get("error") or "unreachable"])
            for cell in ws[ws.max_row]:
                guard(cell)
                cell.fill = PatternFill("solid", fgColor=HIGH)
                cell.font = Font(color="FFFFFF")

    ws = sheet("About")
    s = inv["summary"]
    about = [
        ("Tool", "linux-certs %s" % __version__),
        ("Build", inv["generator"].get("build", BUILD)),
        ("Generated", inv["generated"]),
        ("Warn threshold (days)", inv.get("options", {}).get("warn_days", WARN_DAYS_DEFAULT)),
        ("Hosts total", s["hosts_total"]),
        ("Hosts reachable", s["hosts_reachable"]),
        ("Hosts failed", s["hosts_failed"]),
        ("Certificates", s["certs_total"]),
        ("Expired", s["certs_expired"]),
        ("Expiring soon", s["certs_expiring"]),
        ("Weak material", s["certs_weak"]),
        ("Note", "Report-only. Trust-store bundles (ca-bundle*) are skipped by "
                 "default; add their dir with --root to include them."),
    ]
    for k, v in about:
        ws.append([k, v])
        guard(ws.cell(ws.max_row, 2))
    ws.column_dimensions["A"].width = 24
    ws.column_dimensions["B"].width = 74

    for w in wb.worksheets:
        for col in "ABCDEFGHI":
            if w[col + "1"].value:
                w.column_dimensions[col].width = max(
                    w.column_dimensions[col].width or 0, 14)

    swept = sweep(wb)
    wb.save(path)
    bad = verify(path)
    if bad:
        raise RuntimeError("report has formula cells after sweep: %s" % bad)
    return swept


def _keydesc(c):
    alg = (c.get("keyalg") or "").replace("Encryption", "")
    bits = c.get("keybits")
    return ("%s %s" % (alg, ("%d-bit" % bits) if bits else "")).strip()


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def say(msg):
    print(msg, file=sys.stderr, flush=True)


def do_scan(hosts, cfg, args):
    say("linux-certs %s [build %s] — scan, %d host(s)%s"
        % (__version__, BUILD, len(hosts),
           ", port probe on" if args.probe_ports else ""))
    now = _now()
    script = build_scan_script(args.root or DEFAULT_ROOTS, args.probe_ports,
                               DEFAULT_TLS_PORTS)
    records = []
    for res in run_fleet(hosts, script, cfg, workers=args.workers):
        rec = host_record(res, now, args.warn_days)
        records.append(rec)
        if rec["reachable"]:
            say("  %-40s %3d certs  %d expired  %d expiring  %d weak"
                % (rec["hostname"], rec["counts"]["total"],
                   rec["counts"]["expired"], rec["counts"]["expiring"],
                   rec["counts"]["weak"]))
        else:
            say("  %-40s FAILED: %s" % (res.host, rec["error"]))
    records.sort(key=lambda r: (not r["reachable"],
                                -r["counts"]["expired"], -r["counts"]["expiring"]))
    inv = build_inventory(records, args.warn_days)
    write_inventory(args.inventory, inv)
    write_report(args.output, inv)
    s = inv["summary"]
    say("\nInventory: %s" % args.inventory)
    say("Report:    %s" % args.output)
    say("Totals: %d certs across %d hosts, %d expired, %d expiring (<%dd), %d weak"
        % (s["certs_total"], s["hosts_reachable"], s["certs_expired"],
           s["certs_expiring"], args.warn_days, s["certs_weak"]))
    return inv


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_cfg(args):
    cfg = SSHConfig(
        user=args.user, port=args.port, identity=args.identity,
        escalate=args.escalate, ask_ssh_pass=args.ask_ssh_pass,
        ssh_pass_env=args.ssh_pass_env, ask_sudo_pass=args.ask_sudo_pass,
        sudo_pass_same_as_ssh=args.sudo_pass_same_as_ssh,
        host_key_checking=args.host_key_checking, ssh_opts=args.ssh_opt,
        connect_timeout=args.connect_timeout, cmd_timeout=args.cmd_timeout)
    cfg.resolve_passwords()
    return cfg


def _add_conn_args(ap):
    ap.add_argument("-H", "--hosts", metavar="FILE", help="host list file")
    ap.add_argument("-u", "--user", help="default SSH user")
    ap.add_argument("-p", "--port", help="default SSH port")
    ap.add_argument("-i", "--identity", help="SSH private key")
    ap.add_argument("--escalate", choices=("none", "sudo"), default="sudo",
                    help="sudo lets the scan read root-only cert paths")
    ap.add_argument("--ask-ssh-pass", action="store_true")
    ap.add_argument("--ssh-pass-env", metavar="VAR")
    ap.add_argument("--ask-sudo-pass", action="store_true")
    ap.add_argument("--sudo-pass-same-as-ssh", action="store_true")
    ap.add_argument("--ssh-opt", action="append", default=[], metavar="OPT")
    ap.add_argument("--host-key-checking", default="accept-new")
    ap.add_argument("--connect-timeout", type=int, default=10)
    ap.add_argument("--cmd-timeout", type=int, default=120)
    ap.add_argument("--workers", type=int, default=8)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="linux-certs",
        description="Fleet TLS/PKI certificate expiry scanner (report-only).")
    ap.add_argument("--version", action="version",
                    version="linux-certs %s (build %s)" % (__version__, BUILD))
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="scan the fleet, write inventory + report")
    _add_conn_args(sc)
    sc.add_argument("--root", action="append", metavar="DIR",
                    help="cert directory to scan (repeatable; overrides defaults)")
    sc.add_argument("--probe-ports", action="store_true",
                    help="also probe local listening TLS sockets (loopback only)")
    sc.add_argument("--warn-days", type=int, default=WARN_DAYS_DEFAULT,
                    help="days-left threshold for 'expiring' (default 30)")
    sc.add_argument("--inventory", default="cert_inventory.json")
    sc.add_argument("-o", "--output", default="cert_report.xlsx")

    rp = sub.add_parser("report", help="re-render an inventory to xlsx (no SSH)")
    rp.add_argument("--inventory", required=True)
    rp.add_argument("-o", "--output", default="cert_report.xlsx")

    args = ap.parse_args(argv)

    if args.cmd == "report":
        try:
            inv = load_inventory(args.inventory)
        except ValueError as e:
            say("error: %s" % e)
            return 2
        write_report(args.output, inv)
        say("Report: %s" % args.output)
        return 0

    hosts = parse_hosts(args.hosts) if getattr(args, "hosts", None) else []
    if not hosts:
        ap.error("no hosts: pass -H/--hosts FILE")
    cfg = build_cfg(args)
    do_scan(hosts, cfg, args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
