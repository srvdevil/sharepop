#!/usr/bin/env bash
# Build build/sharepop_<version>_all.deb (needs dpkg-deb).
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
VERSION="$(python3 src/sharepop --version | awk '{print $2}')"
ROOT="build/sharepop_${VERSION}_all"
rm -rf "$ROOT"
install -d "$ROOT/DEBIAN" "$ROOT/usr/bin" "$ROOT/etc/xdg/autostart" \
           "$ROOT/usr/share/applications" "$ROOT/usr/share/doc/sharepop" \
           "$ROOT/usr/share/icons/hicolor/scalable/apps" "$ROOT/usr/share/nemo/actions"
install -m 755 src/sharepop "$ROOT/usr/bin/"
install -m 644 data/sharepop-autostart.desktop "$ROOT/etc/xdg/autostart/sharepop.desktop"
install -m 644 data/sharepop.desktop "$ROOT/usr/share/applications/sharepop.desktop"
install -m 644 data/sharepop.nemo_action "$ROOT/usr/share/nemo/actions/sharepop.nemo_action"
install -m 644 data/sharepop.svg "$ROOT/usr/share/icons/hicolor/scalable/apps/sharepop.svg"
install -m 644 LICENSE "$ROOT/usr/share/doc/sharepop/copyright"
install -m 644 README.md "$ROOT/usr/share/doc/sharepop/README.md"
cat > "$ROOT/DEBIAN/control" <<CTRL
Package: sharepop
Version: $VERSION
Section: net
Priority: optional
Architecture: all
Depends: python3, python3-gi, gir1.2-gtk-3.0, python3-cryptography, avahi-daemon, avahi-utils, libnotify-bin, xdg-utils
Recommends: bluez
Installed-Size: $(du -sk "$ROOT/usr" | cut -f1)
Maintainer: SharePop contributors <noreply@github.com>
Homepage: https://github.com/srvdevil/sharepop
Description: Quick Share for Linux: send and receive files with Android phones
 Makes this computer show up in the Quick Share sheet of Android phones on
 the same Wi-Fi network. Asks before accepting, shows the matching PIN, and
 saves files to Downloads. Links and text go to the clipboard. Sends files
 to nearby phones too (right-click > Send to phone, or sharepop --send).
 Also visible over Bluetooth, for phones that turn off Wi-Fi for Quick Share.
 Unofficial; not affiliated with Google.
CTRL
cat > "$ROOT/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q /usr/share/icons/hicolor || true
echo "SharePop installed. Log out and back in (or run 'sharepop'), then share"
echo "from your Android phone with Quick Share and pick this computer."
echo "To send to a phone: right-click files > Send to phone, or: sharepop --send FILE"
if grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf; then
  echo
  echo "Your firewall (ufw) is on. So phones can connect, run:"
  echo "  sudo ufw allow 46337/tcp comment SharePop && sudo ufw allow 5353/udp comment mDNS"
fi
POST
chmod 755 "$ROOT/DEBIAN/postinst"
cat > "$ROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "upgrade" ]; then
  pkill -f "/usr/bin/sharepop --foreground" >/dev/null 2>&1 || true
fi
PRERM
chmod 755 "$ROOT/DEBIAN/prerm"
dpkg-deb --root-owner-group --build "$ROOT" >/dev/null
echo "Built $ROOT.deb"
