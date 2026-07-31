# Contributing

Bug reports and pull requests are welcome.

- Keep `ssh_exec.py` and `xlsx_safe.py` in sync with the rest of the family.
- Cert parsing happens on the target with openssl; this side parses simple
  key=value records. Add a fixture under `tests/fixtures/` for any new output
  shape rather than testing over SSH.
- Run `pytest -q` before opening a PR. CI runs on Python 3.9 through 3.12.
- Plain, direct writing in docs and messages.
