# Security

## Reporting

Report vulnerabilities privately through GitHub Security Advisories on this
repository. Please do not disclose details publicly until a fix is released.

## Handling of credentials and run artifacts

- SSH and sudo passwords are passed over stdin or the `SSHPASS` environment
  variable, never as command-line arguments.
- The scan is read-only. It runs openssl on the target to read certificate
  metadata and changes nothing on a host. With password sudo the script itself
  is staged in a 0600 file in `/dev/shm` (or `/tmp`) and removed afterwards. Sudo is used only to read root-owned
  cert paths.
- Port probing, when enabled, runs on the host itself and connects only to
  the addresses its own services listen on.
- The inventory and report enumerate your certificates and their locations.
  They are created with mode 0600 and gitignored. Do not commit them.
- Values written into the Excel report are neutralised against spreadsheet
  formula injection.
