# linux-certs

Fleet-wide TLS/PKI certificate expiry scanner for RHEL 9. SSH in, find the
certificates, and report how long each has left, plus weak key material. Output
is a formatted Excel report and a JSON inventory.

Report-only. It never renews, reissues, or changes anything on a target. Renewal
is CA-specific and out of scope. (With password sudo the collector script itself
is staged in a private file in `/dev/shm`, or `/tmp`, and removed afterwards.)

Part of a family with [linux-audit](https://github.com/vikozs/linux-audit),
[linux-harden](https://github.com/vikozs/linux-harden),
[linux-diskspace](https://github.com/vikozs/linux-diskspace), and
[linux-patch](https://github.com/vikozs/linux-patch). It shares their transport
(`ssh_exec.py`) and Excel safety layer (`xlsx_safe.py`).

## What it looks at

- **Files.** Certificates under a set of roots (default: RHEL service and leaf
  cert directories such as `/etc/pki/tls/certs`, `/etc/httpd`, `/etc/nginx`,
  `/etc/pki/dovecot`, `/etc/pki/ipa`). Multi-cert bundles are expanded so chain
  certs are seen. In the default roots the system trust store (`ca-bundle*`,
  `tls-ca-bundle*`, `email-ca-bundle*`, `objsign-ca-bundle*`) is skipped, so the
  report is your leaf and service certs, not 130 rows of shipped CAs. Other
  bundles, such as `site-bundle.crt`, are read. With `--root` nothing is
  skipped. Directories are searched four levels deep; `--max-depth` changes
  that, and a root with more below it is listed on the Errors sheet.
- **Ports** (opt-in, `--probe-ports`). Local listening TLS sockets, probed by
  the host itself, on the address each service listens on, with
  `openssl s_client`. The ports are 443, 465, 563, 636, 853, 989, 990, 993, 995,
  1443, 2376, 3269, 4443, 5061, 5671, 6443, 8443 and 9443; add others with
  `--extra-port 10443` (repeatable). STARTTLS services are not probed.

For each certificate it records subject, issuer, serial, validity dates,
days-left, key type and size, and signature algorithm. It then classifies each
as expired, expiring, not yet valid, or valid, and flags weak material.

Parsing runs on the target with `openssl` (guaranteed on RHEL), so this side
only handles simple records.

## Requirements

- Python 3.9+ and `openpyxl` on the machine you run it from.
- `sshpass` on that machine if you use password SSH login.
- `openssl` on the targets (present by default on RHEL 9).

```
pip install -r requirements.txt
```

## Usage

Scan the fleet, writing `cert_inventory.json` and `cert_report.xlsx`:

```
python3 linux_certs.py scan -H hosts.txt -u local.user \
    --ask-ssh-pass --sudo-pass-same-as-ssh
```

Warn earlier (flag anything inside 45 days) and probe listening TLS ports too:

```
python3 linux_certs.py scan -H hosts.txt -u local.user \
    --ask-ssh-pass --sudo-pass-same-as-ssh --warn-days 45 --probe-ports
```

Scan custom directories, including the trust store:

```
python3 linux_certs.py scan -H hosts.txt -u local.user --ask-ssh-pass \
    --root /etc/pki/tls/certs --root /etc/pki/ca-trust/source/anchors
```

Re-render an existing inventory to Excel without touching the fleet:

```
python3 linux_certs.py report --inventory cert_inventory.json -o report.xlsx
```

Sudo is used only to read root-owned cert paths. If your certs are world
readable you can drop it with `--escalate none`.

### Authentication

Password SSH plus password sudo, sharing one domain account:

```
python3 linux_certs.py scan -H hosts.txt -u local.user \
    --ask-ssh-pass --sudo-pass-same-as-ssh
```

Key-based auth:

```
python3 linux_certs.py scan -H hosts.txt -u local.user -i ~/.ssh/id_ed25519
```

Passwords travel via stdin or the `SSHPASS` env var, never on the command line.

## Output

`cert_report.xlsx` sheets:

- Summary: one row per host in your list, failed hosts first, with the name the
  machine reports, the counts, and whether the scan was complete.
- Certificates: every cert, with common name, source, issuer, expiry date,
  days-left, status, key, and signature algorithm.
- Expiring Soon: expired and expiring certs, soonest first.
- Weak Material: certs with an undersized key or a SHA-1/MD5 signature.
- Errors: hosts that could not be reached, were scanned only in part, or lacked
  openssl, and on the other hosts every file, directory, named root or port that
  could not be read.
- About: tool version, build stamp, threshold, totals.

`cert_inventory.json` is the same data as structured input for `report`.
Both files are created readable by you only (mode 0600).

Exit codes:

| Code | Meaning |
|------|---------|
| 0 | every host was scanned (expired certificates do not change this) |
| 2 | bad command line, unreadable input or output file |
| 3 | a host failed, was scanned only in part, or has no openssl |

## Notes and limitations

- PEM certificates are parsed. DER-only files are not decoded in this release.
- The system trust store is skipped by default. Name its directory with `--root`
  if you want each CA listed.
- Renewal is out of scope. This tool tells you what is expiring; acting on it is
  left to your CA tooling.

## Development

```
pip install -r requirements.txt pytest
pytest -q
```

The parsers are pure functions. The tests also mint certificates with
`openssl` and run the collector script on them with bash, so the shell scanner
and the parser are tested together.

## License

MIT. See [LICENSE](LICENSE).
