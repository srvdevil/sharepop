# Security Policy

## Supported Versions

Security fixes are applied to the latest minor release on `main`:

| Version | Supported |
| :--- | :--- |
| `1.2.x` | Yes |
| `< 1.2.0` | No |

## Security Model

- SharePop operates strictly on your local network (mDNS + TCP) and optional local Bluetooth (BLE + RFCOMM); it has no cloud backend or telemetry.
- Transfers use UKEY2 (P-256 ECDH) to derive per-session AES-256-CBC and HMAC-SHA256 keys and display a 4-digit verification PIN on both devices.
- Nothing is written to disk until you explicitly click **Accept**.
- Received filenames are sanitized against directory traversal, control characters, and dotfiles, never overwrite existing files, and are created with owner-only (`0600`) permissions.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability** on this repository) with:
- Affected SharePop version and Linux distribution/desktop environment
- Reproduction steps or proof of concept
- Impact assessment

You will receive an acknowledgement as soon as possible, and confirmed issues will be patched before public disclosure.
