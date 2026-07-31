# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
semantic versioning.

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
