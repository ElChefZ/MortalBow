# Security policy

MortalBow is an **early release** of security software. Reports are very welcome.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's
[private vulnerability reporting](../../security/advisories/new) on this repository instead.
Include the MortalBow version (`mortalbow version`), the Windows version and the steps to reproduce.
You should get an answer within 7 days.

## Scope

In scope: the service and command line (`crates/mb-cli`), the core logic (`crates/mb-core`), the Windows
layer (`crates/mb-win`), the interface (`crates/mb-ui`), the installer (`crates/mb-setup`) and the
release files.

Examples of what matters most:
- a way for a program **without administrator rights** to change the protection, the firewall rules, the
  quarantine or the files in `C:\ProgramData\MortalBow`;
- a crafted file that crashes or hangs the scanner, or makes it read outside its limits;
- a way to get a file out of quarantine and running without the user restoring it;
- a way to make the new version notice open anything other than this repository's releases page;
- a signed-list update accepted without a valid signature, or an older list replacing a newer one.

Known limits (not vulnerabilities, documented in the README):
- there is no kernel driver, so files are checked seconds after they appear, not before they open;
- malware that is already administrator can stop the service;
- a vulnerable driver that is already loaded beats any user-mode program;
- behavior, ransomware and camera alerts are warnings, not blocks;
- blocking is by IP, not by domain.

## Design summary

The service runs as LocalSystem and does the protection. The interface runs without privileges and only
reads; every change goes through `mortalbow.exe` elevated, authorized by Windows UAC. All parsing of
untrusted files happens in `mb-core`, which forbids `unsafe` code. The firewall uses the Windows
Filtering Platform from user mode, with persistent filters. List updates need an Ed25519 signature and a
newer version number. The service makes no network connections. The interface makes one only when the user turns on the new version notice (off by default): a daily HTTPS GET to `api.github.com` through WinHTTP, TLS 1.2+, no redirects, response size capped, and the release link is accepted only if it points to this repository's releases page.

## Status

The project has had internal security reviews only. An independent audit has not been done yet, and
the executables are not code-signed yet.
