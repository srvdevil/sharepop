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
- No received data is written to disk until you explicitly click **Accept**.
- While SharePop runs with Bluetooth on, the adapter accepts connections from unpaired devices (Quick Share needs this) and may be visible in other devices' Bluetooth lists. This is switched off again when SharePop stops; `sharepop --bluetooth off` avoids it.
- A local log (`~/.cache/sharepop/log`, mode `0600`, about 256 KB plus one older file) records connection times, device names and addresses, and transfer sizes. It holds no file names or contents and is never sent anywhere.
- Received filenames are sanitized against directory traversal, control characters, and dotfiles, never overwrite existing files, and are created with owner-only (`0600`) permissions.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability** on this repository) with:
- Affected SharePop version and Linux distribution/desktop environment
- Reproduction steps or proof of concept
- Impact assessment

You will receive an acknowledgement as soon as possible, and confirmed issues will be patched before public disclosure.
