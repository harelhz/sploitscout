# Changelog

## 2.1.0 (not released yet)

- New name: sploitscout is now **pwnradar**, because the old name was too close to SploitScan. The downloaded lists now
  live in `~/.local/share/pwnradar`, so run `pwnradar --update` once if you used them.
- Look up a CVE number: `pwnradar CVE-2021-41773`. Before, the answer was "No exploit known" even for famous ones.
- Saved nmap scans: the exact versions that the scripts `smb-os-discovery` and `http-server-header` found are used.
- New banner that fits a terminal with 80 columns.
- A man page and Debian packaging.

## 2.0.0 (2026-12-26)

- Rewritten in Rust, with its own port scanner and service detection. nmap is optional now.

## 0.1.0 (2026-11-30)

- First release, in Python.
