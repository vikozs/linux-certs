# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
semantic versioning.

## [1.1.0] - 2026-12-30

### Fixed
- Bundles named `*-bundle.crt` or `*-bundle.pem` were skipped without a word.
  Only the system trust store is skipped now, and only in the default roots:
  `--root` includes everything, as documented.
- Port probe connected to 127.0.0.1 only and missed services that listen on
  another address. It now uses the address the service listens on.
- An interrupted or failed collection is reported as not complete.
- Files, directories and named roots that cannot be read, ports without a
  certificate, and broken or cut off PEM blocks are listed on the Errors sheet.
- Control characters in a certificate or host answer no longer stop the report,
  and are not sent to the terminal.
- The common name is read correctly when it is quoted, escaped, or has a slash.
- RSASSA-PSS signatures with SHA-1 are flagged as weak.
- Expected errors print one line instead of a traceback, and the ssh error shown
  is the cause, not the first warning.
- `--ssh-opt` overrides the built-in ssh options. `[address]:port` works for
  IPv6 in the host list. Names that ssh would read as options are refused.
- `xlsx_safe.py verify` also sees formulas with attributes.

### Changed
- Exit code 3 when a host failed or was scanned only in part, 2 for errors.
- The report names hosts as in the host list; the name a machine reports has its
  own column. Summary lists failed hosts too.
- New status `not_yet_valid`.
- Inventory and report are created with mode 0600.

### Added
- `--extra-port`, `--max-depth`, and a single file as `--root`.

## [1.0.0] - 2026-07-31

Initial release.

### Added
- `scan` mode: SSH the fleet, find certificates under a set of roots, parse each
  with openssl on the target, and report subject, issuer, validity dates,
  days-left, key type and size, and signature algorithm. Writes a JSON
  inventory and a formatted Excel report.
- Status classification: expired, expiring (`--warn-days`, default 30), valid.
- Weak-material flagging: RSA/DSA keys under 2048 bit, SHA-1 and MD5 signatures.
- Trust-store bundles (`ca-bundle*`) are skipped by default so the report is
  leaf and service certs. Point `--root` at a bundle dir to include them.
- `--probe-ports`: opt-in probing of local listening TLS sockets, loopback only.
- `report` mode: re-render an existing inventory to Excel with no SSH.
- Shared `ssh_exec.py` transport and `xlsx_safe.py` Excel safety layer from the
  linux-audit family.
- Test suite built from certificates minted with precise validity dates and run
  through the real collector script. GitHub Actions CI on Python 3.9-3.12.
