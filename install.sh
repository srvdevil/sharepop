#!/usr/bin/env bash
# SharePop installer (per user, no root needed except to install missing packages).
# Usage: ./install.sh            install for the current user
#        ./install.sh --no-deps  skip the package check
set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")"
BIN="${XDG_BIN_HOME:-$HOME/.local/bin}"
AUTOSTART="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
ICONS="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"

if [ "${1:-}" != "--no-deps" ]; then
  missing=()
  for c in python3 avahi-publish-service notify-send xdg-open; do
    command -v "$c" >/dev/null 2>&1 || missing+=("$c")
  done
  python3 -c 'import gi; gi.require_version("Gtk","3.0"); from gi.repository import Gtk' \
    >/dev/null 2>&1 || missing+=("python3-gi")
  python3 -c 'import cryptography' >/dev/null 2>&1 || missing+=("python3-cryptography")
  if [ ${#missing[@]} -gt 0 ]; then
    echo "Missing: ${missing[*]}"
    if command -v apt-get >/dev/null; then
      echo "Installing with apt (your password may be asked)..."
      sudo apt-get install -y python3 python3-gi gir1.2-gtk-3.0 python3-cryptography \
        avahi-daemon avahi-utils libnotify-bin xdg-utils
    elif command -v dnf >/dev/null; then
      sudo dnf install -y python3 python3-gobject gtk3 python3-cryptography avahi avahi-tools \
        libnotify xdg-utils
    elif command -v pacman >/dev/null; then
      sudo pacman -S --needed python python-gobject gtk3 python-cryptography avahi libnotify xdg-utils
    else
      echo "Please install these packages yourself, then run this script again." >&2
      exit 1
    fi
  fi
  if command -v systemctl >/dev/null && ! systemctl is-active --quiet avahi-daemon; then
    echo "Starting the avahi-daemon service (lets phones find this computer)..."
    sudo systemctl enable --now avahi-daemon || true
  fi
fi

# Phones connect in on SharePop's TCP port (over IPv4 or IPv6) and find it with mDNS.
offer_firewall() {
  local port answer
  port="$(python3 -c 'import json,os
p=os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"),"sharepop","config.json")
print(json.load(open(p)).get("port") or 46337)' 2>/dev/null || echo 46337)"
  if command -v ufw >/dev/null && grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf; then
    echo
    echo "Your firewall (ufw) is on. Phones need port $port/tcp and mDNS (5353/udp) to reach SharePop."
    read -r -p "Allow them now? [Y/n] " answer || answer=n
    case "$answer" in
      [nN]*) echo "Skipped. If phones can't connect, see Troubleshooting in the README." ;;
      *) sudo ufw allow "$port/tcp" comment 'SharePop' && sudo ufw allow 5353/udp comment 'mDNS' ;;
    esac
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    echo
    echo "Your firewall (firewalld) is on. Phones need port $port/tcp and mDNS to reach SharePop."
    read -r -p "Allow them now? [Y/n] " answer || answer=n
    case "$answer" in
      [nN]*) echo "Skipped. If phones can't connect, see Troubleshooting in the README." ;;
      *) sudo firewall-cmd --permanent --add-port="$port/tcp" --add-service=mdns \
           && sudo firewall-cmd --reload ;;
    esac
  fi
}
if [ -t 0 ]; then offer_firewall; fi

mkdir -p "$BIN" "$AUTOSTART" "$APPS" "$ICONS"
"$BIN/sharepop" --quit >/dev/null 2>&1 || true
install -m 755 src/sharepop "$BIN/"
install -m 644 data/sharepop.svg "$ICONS/"
sed "s|^Exec=.*|Exec=$BIN/sharepop --foreground|" data/sharepop-autostart.desktop > "$AUTOSTART/sharepop.desktop"
sed "s|^Exec=sharepop|Exec=$BIN/sharepop|" data/sharepop.desktop > "$APPS/sharepop.desktop"
# Right-click > Send to phone, in Nemo (Cinnamon) and Nautilus (GNOME)
NEMO="${XDG_DATA_HOME:-$HOME/.local/share}/nemo/actions"
mkdir -p "$NEMO"
sed "s|^Exec=sharepop|Exec=$BIN/sharepop|" data/sharepop.nemo_action > "$NEMO/sharepop.nemo_action"
if command -v nautilus >/dev/null 2>&1; then
  NAUT="${XDG_DATA_HOME:-$HOME/.local/share}/nautilus/scripts"
  mkdir -p "$NAUT"
  sed "s|exec sharepop|exec $BIN/sharepop|" data/sharepop-nautilus-script > "$NAUT/Send to phone"
  chmod 755 "$NAUT/Send to phone"
fi
gtk-update-icon-cache -q "${ICONS%/scalable/apps}" 2>/dev/null || true

setsid -f "$BIN/sharepop" >/dev/null 2>&1 < /dev/null || true
sleep 1

echo
"$BIN/sharepop" --status || true
echo
echo "On your Android phone: Share > Quick Share, and pick this computer."
echo "To send to a phone: right-click files > Send to phone, or run: sharepop --send FILE"
echo "Phones must be on the same Wi-Fi network. If it doesn't show up, see"
echo "'Troubleshooting' in the README (usually a firewall)."
