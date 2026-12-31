# Changelog

All notable changes to SharePop will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.2] - 2027-01-01

### Fixed
- Phones and tablets that were never paired with the computer failed at "Connecting…" or needed several taps: Linux refused their Bluetooth connections. SharePop now makes the adapter connectable while it runs and restores it when it stops.
- Transfers that start over Bluetooth move to Wi-Fi when both devices are on the same network, instead of staying at Bluetooth speed.

### Added
- A small local connection log in `~/.cache/sharepop/log` for troubleshooting (no file names or contents).

### Security
- The limit on concurrent incoming connections now covers Bluetooth as well as Wi-Fi.

## [1.2.1] - 2026-12-25

### Security
- Validate `http://` and `https://` schemes before opening received `TEXT_URL` links with `xdg-open`.
- Stop copying received Wi-Fi passwords to the clipboard automatically and pass WPA PSKs to `nmcli` via a temporary `0600` `passwd-file` instead of command-line arguments.
- Harden received filename sanitization (strip control characters and leading dots) and create received files with `0600` permissions.
- Reject negative offsets on `BYTES` payloads, cap concurrent incoming connections (`8`), and enforce a 120-second approval prompt timeout.
- Replace `random` with `secrets` for endpoint and payload ID generation.
- Replace machine-specific fixture values in `tests/test_protocol.py` with generic synthetic test data.

### Fixed
- Harden `data/sharepop-nautilus-script` against filenames containing spaces or shell glob characters.
- Remove duplicate main category from `data/sharepop.desktop` (`desktop-file-validate` clean).
- Preserve `~/.config/sharepop` by default in `uninstall.sh` unless `--purge` is passed.
- Add `DEBIAN/prerm` to stop running SharePop instances cleanly on `.deb` remove or upgrade.
- Update `.deb` install version example in `README.md` (`1.0.1` → `1.2.0`) and add Linux Pop Suite cross-links.

### Added
- Regression tests for filename sanitization, URL scheme validation, `0600` file permissions, negative `BYTES` offsets, and Nautilus script argument handling.
- GitHub Actions CI workflow, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and issue templates.

## [1.2.0] - 2026-12-13

### Added
- Receive files over Bluetooth (BLE advertisement + GATT + RFCOMM via BlueZ D-Bus) for Android phones that disable Wi-Fi during Quick Share.
- `--bluetooth on|off` CLI option.

## [1.1.0] - 2026-12-13

### Added
- Send files, links, and text from Linux to Android phones (`sharepop --send`, `sharepop --text`, Nemo/Nautilus context menu, app menu action, and BLE wake beacon).

## [1.0.1] - 2026-12-13

### Added
- Background receiver startup by default (`--foreground` for terminal use) and UFW/firewalld setup prompts in `install.sh`.

## [1.0.0] - 2026-12-13

### Added
- Initial Quick Share receiver for Linux over Wi-Fi (Avahi mDNS, UKEY2 P-256 ECDH, AES-256-CBC + HMAC-SHA256, GTK 3 accept/progress dialog, `.deb` packaging).
