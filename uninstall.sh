#!/usr/bin/env bash
# Remove SharePop for the current user. Received files are never touched.
# Add --purge to also delete saved settings in ~/.config/sharepop.
set -u
BIN="${XDG_BIN_HOME:-$HOME/.local/bin}"
CONF="${XDG_CONFIG_HOME:-$HOME/.config}"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"

if [ -x "$BIN/sharepop" ]; then "$BIN/sharepop" --quit >/dev/null 2>&1
elif command -v sharepop >/dev/null; then sharepop --quit >/dev/null 2>&1; fi
rm -f "$BIN/sharepop" "$CONF/autostart/sharepop.desktop" "$DATA/applications/sharepop.desktop" \
      "$DATA/icons/hicolor/scalable/apps/sharepop.svg" "$DATA/nemo/actions/sharepop.nemo_action" \
      "$DATA/nautilus/scripts/Send to phone"
if [ "${1:-}" = "--purge" ]; then
  rm -rf "$CONF/sharepop"
  echo "SharePop and its saved settings removed. Files you received are still in your Downloads folder."
else
  echo "SharePop removed. Saved settings are kept in $CONF/sharepop (run with --purge to delete them)."
  echo "Files you received are still in your Downloads folder."
fi
