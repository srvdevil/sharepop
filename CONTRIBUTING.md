# Contributing to SharePop

Thanks for helping improve SharePop!

## Philosophy

- Keep SharePop lightweight, native to Linux (Python 3 + GTK 3), and privacy-first.
- Avoid unnecessary dependencies or heavy frameworks.
- Never claim compatibility with untested distributions, desktop environments, or display servers (e.g., Wayland) without real test evidence.

## Local Development & Verification

Before opening a pull request, run the full local verification suite:

```bash
# End-to-end protocol & unit tests
python3 tests/test_protocol.py

# Static checks
ruff check src/sharepop tests/test_protocol.py
shellcheck install.sh uninstall.sh build-deb.sh data/sharepop-nautilus-script
desktop-file-validate data/sharepop.desktop data/sharepop-autostart.desktop

# Debian package build check
./build-deb.sh
```

## Pull Request Guidelines

- Keep changes focused and minimal; include regression tests for bug fixes or security changes.
- Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
- Never commit credentials, personal emails/hostnames/MAC addresses, or machine-specific paths.
