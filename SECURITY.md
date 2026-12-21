# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security vulnerabilities.

Report the issue privately through the repository's **Security** tab
(GitHub private vulnerability reporting). Include:

- Affected version
- Operating system
- A description of the vulnerability
- Reproduction steps or a proof of concept
- Potential impact

You can expect an initial acknowledgement and a coordinated disclosure plan.

## Supported versions

Security fixes are applied to the latest released version.

## Scope

Areas of particular interest:

- Archive path traversal and unsafe extraction behaviour
- Password handling and key/secret wiping
- Integrity-check bypasses
- Memory-safety issues in parsing and decompression
- RAR extraction safety through the embedded UnRAR component

## Third-party components

The RAR backend uses the UnRAR library under RARLAB's license. Reports about
UnRAR itself should also be directed to RARLAB. See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
