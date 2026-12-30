#!/usr/bin/env python3
"""
linux_certs.py: fleet-wide TLS/PKI certificate expiry scanner for RHEL 9.

Fifth tool in the family (linux-audit, linux-harden, linux-diskspace,
linux-patch). Reuses ssh_exec.py (transport) and xlsx_safe.py (Excel safety).

Report-only. It finds certificates and reports how long they have left. It
never renews, reissues, or writes anything to a target. Renewal is CA-specific
and out of scope.

Two things it looks at:

    files    certs under a set of roots (default: RHEL service/leaf cert dirs).
             The system trust store (ca-bundle*, tls-ca-bundle*) is skipped so
             the report is leaf and service certs, not 130 rows of shipped CAs.
             With an explicit --root nothing is skipped.

    ports    (opt-in, --probe-ports) local listening TLS sockets, probed from
             the host itself, on the address they listen on, with
             openssl s_client.

Output is a formatted Excel report and a JSON inventory.

Certificate parsing happens on the target with openssl (guaranteed on RHEL),
so this side only parses simple key=value records.
"""

import argparse
import datetime as _dt
import json
import os
import re
import stat
import sys

from ssh_exec import SSHConfig, parse_hosts, run_fleet

__version__ = "1.1.0"
BUILD = "2026-12-30.coverage"

INVENTORY_SCHEMA = "linux-certs.inventory"
SCHEMA_VERSION = "1.1"

DEFAULT_ROOTS = [
    "/etc/pki/tls/certs", "/etc/pki/httpd", "/etc/httpd",
    "/etc/nginx", "/etc/pki/nginx", "/etc/postfix",
    "/etc/dovecot", "/etc/pki/dovecot", "/etc/pki/ipa", "/etc/ssl/certs",
]

# Curated TLS ports; probed only if actually listening.
DEFAULT_TLS_PORTS = [443, 465, 563, 636, 853, 989, 990, 993, 995,
                     1443, 2376, 3269, 4443, 5061, 5671, 6443, 8443, 9443]

WARN_DAYS_DEFAULT = 30
MAX_DEPTH_DEFAULT = 4

EXIT_OK, EXIT_USAGE, EXIT_INCOMPLETE = 0, 2, 3


# ---------------------------------------------------------------------------
# Remote collector
# ---------------------------------------------------------------------------

def build_scan_script(roots, probe, ports, explicit=False,
                      max_depth=MAX_DEPTH_DEFAULT):
    """The collector. `explicit` means the operator named the roots: then the
    trust store is not skipped and a root that does not exist is reported."""
    root_list = " ".join(_shquote(r) for r in roots)
    port_list = " ".join(str(int(p)) for p in ports)
    probe_block = ""
    if probe:
        probe_block = r"""
if ! command -v ss >/dev/null 2>&1; then
  problem "ports" "ss is not available, no port was probed"
elif ! listeners="$(ss -H -lnt 2>/dev/null)"; then
  problem "ports" "ss failed, no port was probed"
else
  for P in __PORTS__; do
    seen=" "; pems=""
    for A in $(printf '%s\n' "$listeners" | awk '{print $4}' | grep -E ":$P$" | sort -u); do
      addr="${A%:*}"
      case "$addr" in
        '*'|0.0.0.0) addr=127.0.0.1; lbl="port:$P" ;;
        '[::]'|'::') addr='[::1]'; lbl="port:$P" ;;
        *:*%*) lbl="port:$addr:$P" ;;
        *) addr="${addr%%%*}"; lbl="port:$addr:$P" ;;
      esac
      case "$seen" in *" $addr "*) continue ;; esac
      seen="$seen$addr "
      pem="$(timeout 5 openssl s_client -connect "$addr:$P" -servername localhost </dev/null 2>/dev/null | openssl x509 -outform pem 2>/dev/null)"
      if [ -z "$pem" ]; then
        problem "$lbl" "listening, but no TLS certificate was received"
        continue
      fi
      # the same service on 0.0.0.0 and [::] is one row
      case "$pems" in *"$lbl $pem"*) continue ;; esac
      pems="$pems$lbl $pem"
      printf '%s\n' "$pem" | emit_cert probe "$lbl"
    done
  done
fi
""".replace("__PORTS__", port_list)

    tmpl = r"""
set -u
export LC_ALL=C
explicit=__EXPLICIT__; depth=__DEPTH__
have_openssl=1; command -v openssl >/dev/null 2>&1 || have_openssl=0

oneline() { printf '%s' "$1" | tr '\n\r' '??'; }

problem() {  # $1=path or subject, $2=reason
  echo "===PROBLEM==="
  echo "path=$(oneline "$1")"
  echo "reason=$2"
}

emit_cert() {  # $1=source label, $2=path label ; PEM cert on stdin
  src="$1"; lbl="$(oneline "$2")"; pem="$(cat)"
  [ -z "$pem" ] && return 0
  base="$(printf '%s\n' "$pem" | openssl x509 -noout -subject -issuer -serial -startdate -enddate 2>/dev/null)" || base=""
  if [ -z "$base" ]; then
    echo "===CERT==="
    echo "source=$src"
    echo "path=$lbl"
    echo "error=openssl cannot read this certificate"
    return 0
  fi
  text="$(printf '%s\n' "$pem" | openssl x509 -noout -text 2>/dev/null)"
  keybits="$(printf '%s\n' "$text" | sed -n 's/.*Public-Key: (\([0-9]*\) bit.*/\1/p' | head -1)"
  keyalg="$(printf '%s\n' "$text" | sed -n 's/.*Public Key Algorithm: //p' | head -1)"
  sigalg="$(printf '%s\n' "$text" | awk '
    !alg && /Signature Algorithm:/ { alg=$3; if (tolower(alg) != "rsassapss") exit; next }
    alg && /Hash Algorithm:/ { alg=alg "-" $3; exit }
    END { print alg }')"
  echo "===CERT==="
  echo "source=$src"
  echo "path=$lbl"
  printf '%s\n' "$base"
  echo "keyalg=$keyalg"
  echo "keybits=$keybits"
  echo "sigalg=$sigalg"
}

process_file() {
  f="$1"; bn="${f##*/}"
  if [ "$explicit" = 0 ]; then
    case "$bn" in
      ca-bundle*|tls-ca-bundle*|email-ca-bundle*|objsign-ca-bundle*) return 0 ;;
    esac
  fi
  if [ ! -r "$f" ]; then problem "$f" "file cannot be read"; return 0; fi
  inblk=0; block=""
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      *"-----BEGIN CERTIFICATE-----"*|*"-----BEGIN TRUSTED CERTIFICATE-----"*)
        [ "$inblk" = 1 ] && printf '%s\n' "$block" | emit_cert file "$f"
        inblk=1; block="$line" ;;
      *"-----END CERTIFICATE-----"*|*"-----END TRUSTED CERTIFICATE-----"*)
        [ "$inblk" = 1 ] || continue
        block="$block
$line"
        printf '%s\n' "$block" | emit_cert file "$f"
        inblk=0; block="" ;;
      *) [ "$inblk" = 1 ] && block="$block
$line" ;;
    esac
  done < "$f" 2>/dev/null
  # a block without its END line: the file is cut off
  [ "$inblk" = 1 ] && printf '%s\n' "$block" | emit_cert file "$f"
  return 0
}

list_files() {  # NUL separated paths
  for R in __ROOTS__; do
    if [ -d "$R" ]; then
      find -L "$R" -maxdepth "$depth" -type f \( -name '*.crt' -o -name '*.pem' -o -name '*.cer' -o -name '*.cert' \) -print0 2>/dev/null
    elif [ -f "$R" ]; then
      printf '%s\0' "$R"
    fi
  done
}

check_roots() {
  for R in __ROOTS__; do
    if [ ! -e "$R" ]; then
      [ "$explicit" = 1 ] && problem "$R" "does not exist (or its directory cannot be read)"
      continue
    fi
    [ -d "$R" ] || continue
    find -L "$R" -maxdepth "$((depth - 1))" -type d \( ! -readable -o ! -executable \) -prune -print0 2>/dev/null \
      | while IFS= read -r -d '' d; do problem "$d" "directory cannot be read"; done
    deep="$(find -L "$R" -mindepth "$depth" -maxdepth "$depth" -type d ! -empty -print -quit 2>/dev/null)"
    [ -n "$deep" ] && problem "$R" "directories below level $depth were not searched (--max-depth)"
  done
  return 0
}

echo "===FACTS==="
echo "hostname=$(hostname -f 2>/dev/null || hostname 2>/dev/null)"
echo "distro=$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || echo unknown)"
echo "openssl=$have_openssl"

if [ "$have_openssl" = 1 ]; then
  check_roots
  list_files | while IFS= read -r -d '' p; do
    r="$(readlink -f -- "$p" 2>/dev/null)"; printf '%s\0' "${r:-$p}"
  done | sort -zu | while IFS= read -r -d '' f; do
    process_file "$f"
  done
__PROBE__
fi
echo "===END==="
"""
    return (tmpl.replace("__ROOTS__", root_list)
            .replace("__EXPLICIT__", "1" if explicit else "0")
            .replace("__DEPTH__", str(int(max_depth)))
            .replace("__PROBE__", probe_block))


def _shquote(s):
    if re.fullmatch(r"[A-Za-z0-9._+:@%/-]+", s or ""):
        return s
    return "'" + str(s).replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# Parsers (pure)
# ---------------------------------------------------------------------------

def parse_scan(stdout):
    """Split collector output into facts, cert blocks, problems and a flag that
    says whether the collector reached its end."""
    facts = {}
    certs = []
    problems = []
    done = False
    cur = None          # None or the dict the next lines belong to
    for line in stdout.split("\n"):
        s = line.strip()
        if s == "===FACTS===":
            cur = facts
        elif s == "===CERT===":
            cur = {}
            certs.append(cur)
        elif s == "===PROBLEM===":
            cur = {}
            problems.append(cur)
        elif s == "===END===":
            cur, done = None, True
        elif cur is not None and "=" in line:
            k, v = line.split("=", 1)
            cur[k.strip()] = v.strip()
    return facts, certs, problems, done


def parse_openssl_date(s):
    """Parse openssl's fixed date format, e.g. 'Jan  1 00:00:00 2027 GMT'."""
    s = (s or "").strip()
    if s.upper().endswith("GMT"):
        s = s[:-3].strip()
    s = re.sub(r"\s+", " ", s)
    dt = _dt.datetime.strptime(s, "%b %d %H:%M:%S %Y")
    return dt.replace(tzinfo=_dt.timezone.utc)


# RFC 2253 style, as openssl prints it now: a value may be quoted or escaped.
_RDN = re.compile(r'([\w.]+)\s*=\s*("(?:[^"\\]|\\.)*"|(?:[^,+"\\]|\\.)*)')
# The old one-line style: /C=US/O=Acme/CN=leaf.example
_CN_SLASH = re.compile(r"/CN=(.*?)(?=/[A-Za-z0-9.]+=|$)")


def _unescape(v):
    """Undo openssl's escapes: \\, and quotes, and \\C4\\8D for UTF-8 bytes."""
    def hexrun(m):
        raw = bytes.fromhex(m.group(0).replace("\\", ""))
        return raw.decode("utf-8", errors="replace")
    v = re.sub(r"(?:\\[0-9A-F]{2})+", hexrun, v)
    return re.sub(r"\\(.)", r"\1", v)


def extract_cn(dn):
    dn = (dn or "").strip()
    bare = re.sub(r"^(?:subject|issuer)=\s*", "", dn)
    if bare.startswith("/"):
        m = _CN_SLASH.search(bare)
        return m.group(1).strip() if m else dn
    v = next((m.group(2).strip() for m in _RDN.finditer(bare)
              if m.group(1) == "CN"), None)
    if v is None:
        return dn
    if len(v) >= 2 and v[0] == v[-1] == '"':
        v = v[1:-1]
    return _unescape(v)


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
        "error": block.get("error"),
    }
    nb = None
    try:
        nb = parse_openssl_date(block.get("notBefore"))
        rec["not_before"] = nb.isoformat()
    except (ValueError, TypeError):
        pass
    try:
        na = parse_openssl_date(block.get("notAfter"))
        rec["not_after"] = na.isoformat()
        rec["days_left"] = (na - now).days
    except (ValueError, TypeError):
        pass
    rec["status"] = classify(rec["days_left"], warn_days)
    if nb is not None and nb > now and rec["status"] != "expired":
        rec["status"] = "not_yet_valid"
    return rec


def _counts(certs):
    def n(status):
        return sum(1 for c in certs if c["status"] == status)
    return {
        "total": len(certs),
        "expired": n("expired"),
        "expiring": n("expiring"),
        "not_yet_valid": n("not_yet_valid"),
        "unknown": n("unknown"),
        "weak": sum(1 for c in certs if c["weak"]),
    }


def host_record(res, now, warn_days):
    facts, blocks, problems, done = parse_scan(res.stdout or "")
    if not facts:
        # nothing usable came back, whatever the exit code says
        return {"host": res.host, "hostname": "", "reachable": False,
                "complete": False,
                "error": res.error or "no output from the collector",
                "facts": {}, "certs": [], "problems": [], "counts": _counts([])}
    certs = [cert_record(b, now, warn_days) for b in blocks]
    certs.sort(key=lambda c: (c["days_left"] if c["days_left"] is not None else 1 << 30))
    error = None
    if not res.ok:
        error = "collection failed part way, the list is not complete: %s" % res.error
    elif not done:
        error = "collection was interrupted, the list is not complete"
    elif facts.get("openssl") != "1":
        error = "openssl not found on host"
    return {
        "host": res.host,
        "hostname": facts.get("hostname") or "",
        "reachable": True,
        "complete": error is None,
        "error": error,
        "facts": facts,
        "certs": certs,
        "problems": [{"path": p.get("path", ""), "reason": p.get("reason", "")}
                     for p in problems],
        "counts": _counts(certs),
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
            "hosts_incomplete": sum(1 for r in ok if not r["complete"]),
            "problems": sum(len(r["problems"]) for r in ok),
            "certs_total": sum(r["counts"]["total"] for r in ok),
            "certs_expired": sum(r["counts"]["expired"] for r in ok),
            "certs_expiring": sum(r["counts"]["expiring"] for r in ok),
            "certs_not_yet_valid": sum(r["counts"]["not_yet_valid"] for r in ok),
            "certs_unknown": sum(r["counts"]["unknown"] for r in ok),
            "certs_weak": sum(r["counts"]["weak"] for r in ok),
        },
        "hosts": records,
    }


def make_private(path):
    """Create `path` for the owner only, or take the others' rights away.

    Inventory and report name hosts, paths and weak keys, some of it read as
    root. Devices such as /dev/stdout are left alone.
    """
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def write_inventory(path, inv):
    make_private(path)
    with open(path, "w") as fh:
        json.dump(inv, fh, indent=2)
        fh.write("\n")


def load_inventory(path):
    try:
        with open(path) as fh:
            inv = json.load(fh)
    except ValueError as e:         # broken JSON or broken UTF-8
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
    "not_yet_valid": (MED, "FFFFFF"),
    "unknown": (MED, "FFFFFF"),
}


def write_report(path, inv):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from xlsx_safe import clean, guard, safe_sheet_name, sweep, verify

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

    def add(ws, row):
        ws.append([clean(v) for v in row])
        for c in ws[ws.max_row]:
            guard(c)

    def alarm(ws):
        for c in ws[ws.max_row]:
            c.fill = PatternFill("solid", fgColor=HIGH)
            c.font = Font(color="FFFFFF")

    # Hosts are named as in the host list: what a machine calls itself may be
    # empty, or the same on two machines.
    hosts = inv["hosts"]
    ok = [h for h in hosts if h["reachable"]]

    ws = wb.active
    ws.title = safe_sheet_name("Summary", used)
    header(ws, ["Host", "Reports as", "Distro", "Certs", "Expired", "Expiring",
                "Not Yet Valid", "Unreadable", "Weak", "Scan"])
    for h in sorted(hosts, key=lambda x: (x["reachable"], -x["counts"]["expired"],
                                          -x["counts"]["expiring"])):
        n = h["counts"]
        if not h["reachable"]:
            add(ws, [h["host"], "", "", "", "", "", "", "", "",
                     "FAILED: %s" % (h.get("error") or "unreachable")])
            alarm(ws)
            continue
        state = "complete"
        if h.get("error"):
            state = "NOT COMPLETE: %s" % h["error"]
        elif h.get("problems"):
            state = "%d problem(s), see Errors" % len(h["problems"])
        add(ws, [h["host"], h.get("hostname") or "", h["facts"].get("distro", ""),
                 n["total"], n["expired"], n["expiring"],
                 n.get("not_yet_valid", 0), n.get("unknown", 0), n["weak"], state])
        for col, key in ((5, "expired"), (6, "expiring"), (7, "not_yet_valid"),
                         (8, "unknown")):
            if n.get(key):
                paint_status(ws, col, key)
        if h.get("error"):
            paint_status(ws, 10, "expired")

    ws = sheet("Certificates")
    header(ws, ["Host", "Common Name", "Source/Path", "Issuer", "Not Before",
                "Not After", "Days Left", "Status", "Key", "Sig"])
    for h in ok:
        for c in h["certs"]:
            add(ws, [h["host"], _name(c), c["path"], c["issuer_cn"],
                     (c.get("not_before") or "")[:10],
                     (c["not_after"] or "")[:10], c["days_left"],
                     c["status"], _keydesc(c), c["sigalg"]])
            paint_status(ws, 8, c["status"])

    ws = sheet("Expiring Soon")
    header(ws, ["Host", "Common Name", "Not After", "Days Left", "Source/Path"])
    rows = []
    for h in ok:
        for c in h["certs"]:
            if c["status"] in ("expired", "expiring"):
                rows.append((c["days_left"] if c["days_left"] is not None else 0,
                             [h["host"], _name(c), (c["not_after"] or "")[:10],
                              c["days_left"], c["path"]], c["status"]))
    for _, row, status in sorted(rows, key=lambda r: r[0]):
        add(ws, row)
        paint_status(ws, 4, status)

    ws = sheet("Weak Material")
    header(ws, ["Host", "Common Name", "Source/Path", "Issue"])
    for h in ok:
        for c in h["certs"]:
            if c["weak"]:
                add(ws, [h["host"], _name(c), c["path"], "; ".join(c["weak"])])

    ws = sheet("Errors")
    header(ws, ["Host", "Error", "Source/Path"])
    for h in hosts:
        if not h["reachable"] or h.get("error"):
            add(ws, [h["host"], h.get("error") or "unreachable", ""])
            alarm(ws)
    for h in ok:
        for p in h.get("problems") or []:
            add(ws, [h["host"], p["reason"], p["path"]])
        for c in h["certs"]:
            if c.get("error"):
                add(ws, [h["host"], c["error"], c["path"]])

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
        ("Hosts not complete", s.get("hosts_incomplete", 0)),
        ("Certificates", s["certs_total"]),
        ("Expired", s["certs_expired"]),
        ("Expiring soon", s["certs_expiring"]),
        ("Not yet valid", s.get("certs_not_yet_valid", 0)),
        ("Unreadable", s.get("certs_unknown", 0)),
        ("Weak material", s["certs_weak"]),
        ("Note", "Report-only. The system trust store (ca-bundle*) is skipped "
                 "by default; name its directory with --root to include it."),
    ]
    for k, v in about:
        add(ws, [k, v])
    ws.column_dimensions["A"].width = 24
    ws.column_dimensions["B"].width = 74

    for w in wb.worksheets:
        for col in "ABCDEFGHIJ":
            if w[col + "1"].value:
                w.column_dimensions[col].width = max(
                    w.column_dimensions[col].width or 0, 14)

    swept = sweep(wb)
    make_private(path)
    wb.save(path)
    bad = verify(path)
    if bad:
        raise RuntimeError("report has formula cells after sweep: %s" % bad)
    return swept


def _name(c):
    return "(unreadable certificate)" if c.get("error") else c["cn"]


def _keydesc(c):
    alg = (c.get("keyalg") or "").replace("Encryption", "")
    bits = c.get("keybits")
    return ("%s %s" % (alg, ("%d-bit" % bits) if bits else "")).strip()


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def say(msg):
    """Print to stderr. Host names and errors come from remote machines, so
    anything that could drive the terminal is shown as an escape instead."""
    msg = "".join(c if c.isprintable() or c == "\n"
                  else c.encode("unicode_escape").decode() for c in str(msg))
    print(msg.encode("utf-8", "backslashreplace").decode(), file=sys.stderr, flush=True)


def do_scan(hosts, cfg, args):
    say("linux-certs %s [build %s]: scan, %d host(s)%s"
        % (__version__, BUILD, len(hosts),
           ", port probe on" if args.probe_ports or args.extra_port else ""))
    now = _now()
    ports = sorted(set(DEFAULT_TLS_PORTS) | set(args.extra_port or []))
    script = build_scan_script(args.root or DEFAULT_ROOTS,
                               args.probe_ports or bool(args.extra_port), ports,
                               explicit=bool(args.root), max_depth=args.max_depth)
    records = []
    for res in run_fleet(hosts, script, cfg, workers=args.workers):
        rec = host_record(res, now, args.warn_days)
        records.append(rec)
        if rec["reachable"]:
            say("  %-40s %3d certs  %d expired  %d expiring  %d weak"
                % (rec["host"], rec["counts"]["total"],
                   rec["counts"]["expired"], rec["counts"]["expiring"],
                   rec["counts"]["weak"]))
            if rec["error"]:
                say("  %-40s NOT COMPLETE: %s" % (rec["host"], rec["error"]))
            if rec["problems"]:
                say("  %-40s %d problem(s), see the Errors sheet"
                    % ("", len(rec["problems"])))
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
    if s["hosts_failed"] or s["hosts_incomplete"]:
        say("NOT COMPLETE: %d of %d host(s) failed, %d scanned only in part"
            % (s["hosts_failed"], s["hosts_total"], s["hosts_incomplete"]))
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


def _positive(v):
    n = int(v)
    if n < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return n


def _port(v):
    n = int(v)
    if not 1 <= n <= 65535:
        raise argparse.ArgumentTypeError("must be a port number")
    return n


def _root(v):
    if not v.startswith("/"):
        raise argparse.ArgumentTypeError("must be an absolute path: %r" % v)
    return v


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
    ap.add_argument("--connect-timeout", type=_positive, default=10)
    ap.add_argument("--cmd-timeout", type=_positive, default=120)
    ap.add_argument("--workers", type=_positive, default=8)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="linux-certs",
        description="Fleet TLS/PKI certificate expiry scanner (report-only).")
    ap.add_argument("--version", action="version",
                    version="linux-certs %s (build %s)" % (__version__, BUILD))
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="scan the fleet, write inventory + report")
    _add_conn_args(sc)
    sc.add_argument("--root", action="append", metavar="PATH", type=_root,
                    help="directory or file to scan (repeatable; replaces the "
                         "defaults, and nothing in it is skipped)")
    sc.add_argument("--max-depth", type=_positive, default=MAX_DEPTH_DEFAULT,
                    metavar="N", help="directory levels to search (default %d)"
                    % MAX_DEPTH_DEFAULT)
    sc.add_argument("--probe-ports", action="store_true",
                    help="also probe local listening TLS sockets, from the host "
                         "itself, on these ports: %s"
                         % ", ".join(map(str, DEFAULT_TLS_PORTS)))
    sc.add_argument("--extra-port", action="append", type=_port, metavar="PORT",
                    help="one more port to probe (repeatable; turns the probe on)")
    sc.add_argument("--warn-days", type=int, default=WARN_DAYS_DEFAULT,
                    help="days-left threshold for 'expiring' (default 30)")
    sc.add_argument("--inventory", default="cert_inventory.json")
    sc.add_argument("-o", "--output", default="cert_report.xlsx")

    rp = sub.add_parser("report", help="re-render an inventory to xlsx (no SSH)")
    rp.add_argument("--inventory", required=True)
    rp.add_argument("-o", "--output", default="cert_report.xlsx")

    args = ap.parse_args(argv)

    try:
        if args.cmd == "report":
            inv = load_inventory(args.inventory)
            try:
                write_report(args.output, inv)
            except (KeyError, TypeError, AttributeError) as e:
                raise ValueError("%s is not a complete inventory: %r"
                                 % (args.inventory, e))
            say("Report: %s" % args.output)
            return EXIT_OK

        hosts = parse_hosts(args.hosts) if args.hosts else []
        if not hosts:
            ap.error("no hosts: pass -H/--hosts FILE")
        cfg = build_cfg(args)
        s = do_scan(hosts, cfg, args)["summary"]
    except (OSError, RuntimeError, ValueError) as e:
        say("error: %s" % e)
        return EXIT_USAGE
    return EXIT_INCOMPLETE if s["hosts_failed"] or s["hosts_incomplete"] else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
