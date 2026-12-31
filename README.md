# SharePop

[![Release](https://img.shields.io/github/v/release/srvdevil/sharepop?style=flat-square)](https://github.com/srvdevil/sharepop/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/srvdevil/sharepop/ci.yml?style=flat-square&label=CI)](https://github.com/srvdevil/sharepop/actions)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)

**Quick Share for Linux.** Share from your Android phone, pick your computer, and the file lands in your Downloads folder. Right-click a file on the computer to send it the other way. Like AirDrop, but for Android and Linux.

![SharePop asking to accept a transfer](docs/screenshot.png)

- **Shows up in the Quick Share sheet** of any Android phone on the same Wi-Fi network. No app to install on the phone.
- **Works when the phone drops Wi-Fi.** Some phones (OnePlus, for example) switch off Wi-Fi when Quick Share opens. SharePop is also visible over Bluetooth, so they still find it.
- **Asks first.** A popup shows who is sending, what they are sending, and a PIN that matches the one on the phone. Nothing is saved until you click **Accept**.
- **Files, links, text and Wi-Fi networks.** Files go to Downloads. Links and text are copied to your clipboard, with a button to open links. Shared Wi-Fi networks get a **Connect** button.
- **Sends too.** Right-click files and choose **Send to phone**, pick the phone from the list, and it arrives in the phone's Quick Share like from any other device.
- **Fast.** Files go straight over your Wi-Fi network at full speed, encrypted end to end.
- **Light.** One small Python script, no tray icon, no Electron. It sits in the background until a phone sends something.
- **Safe with your files.** Never overwrites anything (a second `photo.jpg` is saved as `photo (1).jpg`), ignores folder names in what it receives, and removes half-received files if a transfer is cancelled.

## Requirements

- An Android phone with **Quick Share** (formerly Nearby Share). That is most Android phones from the last few years, including Samsung.
- The phone and this computer on the **same Wi-Fi network**, or Bluetooth turned on (on both) for phones that switch off Wi-Fi for Quick Share.
- `python3` with GTK 3 bindings and `python3-cryptography`, plus `avahi-daemon`, `avahi-utils` and `notify-send`. The installer adds them for you on apt, dnf and pacman systems. Most desktops already have them.
- Tested on Linux Mint (Cinnamon, X11). It uses only GTK and standard desktop notifications, so other desktops and Wayland should work too.

## Install

### Debian, Ubuntu, Linux Mint (.deb)

Download `sharepop_<version>_all.deb` from the [Releases](../../releases) page, then:

```bash
sudo apt install ./sharepop_1.2.2_all.deb
```

Log out and back in, or run `sharepop` once. It starts at login from then on.

### Any distro (per user, from source)

```bash
git clone https://github.com/srvdevil/sharepop.git
cd sharepop
./install.sh
```

This installs to `~/.local/bin`, adds a menu entry and an autostart entry, and starts SharePop right away. If your firewall is on, it offers to open the port phones need.

## Usage

On your phone, tap **Share** on any photo, file or link, choose **Quick Share**, and pick your computer. On the computer, check that the PIN matches and click **Accept**.

If your computer doesn't appear, set the phone's Quick Share visibility to **Everyone** (Quick Share settings → *Who can share with you* / *Visibility*). Your computer is not linked to your Google account, so *Your devices* and *Contacts* modes can't see it.

### Sending to a phone

Right-click one or more files in the file manager and choose **Send to phone** (Nemo on Cinnamon; on GNOME it's under *Scripts*). Or open **SharePop → Send files to a phone** from the app menu, or use the terminal. Pick the phone from the list, check the PIN, and accept on the phone.

The phone shows up when its screen is on and Quick Share is open or set to be visible. SharePop also sends the same Bluetooth signal a phone sends when its share sheet opens, which wakes up nearby phones. A phone set to *Contacts* or *Your devices* is listed without a name and won't accept from a computer that isn't signed in to Google, so set it to **Everyone**.

From a terminal:

```bash
sharepop --send photo.jpg notes.pdf     # send files (no files: opens a file chooser)
sharepop --text "https://example.com"   # send a link or some text
sharepop                      # start the receiver in the background (or say it's already on)
SHAREPOP_DEBUG=1 sharepop     # run in this terminal and show what is happening
sharepop --status             # is it running, what name, which folder
sharepop --name "My Laptop"   # change the name phones see
sharepop --folder ~/Phone     # save received files somewhere else
sharepop --bluetooth off      # Wi-Fi only (Bluetooth is on by default)
sharepop --quit               # stop; phones can no longer see this computer
sharepop --version
```

Settings are saved in `~/.config/sharepop/config.json`. By default, phones see your computer's hostname and files go to your Downloads folder.

## Troubleshooting

SharePop keeps a small log of connections in `~/.cache/sharepop/log`. It shows how far a failed transfer got.

**The computer doesn't show up on the phone.**

1. Make sure both are on the same Wi-Fi network (not a guest network, and not a network that isolates devices from each other).
2. Run `sharepop --status` to check it is running.
3. Check that phones can find it: `avahi-browse -rt _FC9F5ED42C8A._tcp` should list your computer.
4. Set the phone's Quick Share visibility to **Everyone**.

**It shows up, but stays on "Connecting…" or fails.** Almost always a firewall. Linux Mint and Ubuntu often have `ufw` turned on, which blocks phones from connecting even though they can see your computer. Allow SharePop's port and mDNS:

```bash
sudo ufw allow 46337/tcp comment SharePop
sudo ufw allow 5353/udp comment mDNS
```

These allow both IPv4 and IPv6. If you limit the rule to your home network (for example `from 192.168.0.0/24`), add a rule for your IPv6 network as well: many phones connect over IPv6, and an IPv4-only rule still blocks them. To check whether the firewall is the problem, run `sudo journalctl -k -g 'DPT=46337' --since -10min` right after a failed attempt; `[UFW BLOCK]` lines mean it is.

With firewalld (Fedora): `sudo firewall-cmd --permanent --add-port=46337/tcp --add-service=mdns && sudo firewall-cmd --reload`.

You can change the port with `sharepop --port 50000`.

**See what is going on.** Stop it with `sharepop --quit`, then run `SHAREPOP_DEBUG=1 sharepop` in a terminal and send something.

## Uninstall

```bash
./uninstall.sh          # keeps your saved settings
./uninstall.sh --purge  # also deletes ~/.config/sharepop
```

For the .deb: `sudo apt remove sharepop`. Files you received stay where they are.

## How it works

SharePop speaks the Quick Share protocol over your local network. It announces itself with mDNS through Avahi, so Android lists it as a nearby device. When a phone connects, the two run Google's UKEY2 key exchange (P-256 ECDH). From that, both sides compute the 4-digit PIN and the AES-256 and HMAC-SHA256 keys that encrypt and sign everything that follows. The phone then describes what it wants to send, SharePop asks you, and the files stream in as encrypted chunks written straight to disk.

Everything is in one Python file, [`src/sharepop`](src/sharepop), including a tiny protobuf encoder, so the only library it needs is `cryptography`. The protocol was worked out by the [NearDrop](https://github.com/grishka/NearDrop) project for macOS; its [protocol notes](https://github.com/grishka/NearDrop/blob/master/PROTOCOL.md) are the best description available.

Over Bluetooth, SharePop does what Google's [Nearby Connections](https://github.com/google/nearby) library does: a small Bluetooth LE advertisement says a Quick Share receiver is here, the phone reads the full details (name and Bluetooth address) from a GATT service, then connects over Bluetooth Classic (RFCOMM) and runs the same protocol as over Wi-Fi. It goes through BlueZ over D-Bus and doesn't need root. If both devices are on the same Wi-Fi network, the transfer then moves from Bluetooth to Wi-Fi by itself.

Linux only takes Bluetooth connections from paired devices unless the adapter is "connectable", so SharePop switches that on while it runs and off when it stops. During that time, other devices may see your computer in their Bluetooth lists. Pairing still needs your approval, and `sharepop --bluetooth off` avoids all of this.

Sending is the same protocol the other way round: SharePop finds receivers with `avahi-browse`, connects, and plays the phone's part of the handshake.

To run the tests (a simulated phone sends files to a real SharePop server, and SharePop sends to itself):

```bash
python3 tests/test_protocol.py
```

### Limitations

- When a phone switches its Wi-Fi off or is on another network, the transfer stays on Bluetooth and is slow (about 50 KB/s): fine for photos, too slow for long videos. Setting up a direct Wi-Fi link for that case (Wi-Fi Direct) is being worked on.
- Apps (APK sharing) are declined. Files, links, text and Wi-Fi networks work.
- iPhones can't use Quick Share. For those, try [LocalSend](https://localsend.org).

## Part of the Linux Pop Suite

Lightweight, privacy-first Linux productivity apps inspired by macOS and Windows:

- **SharePop** — Quick Share for Linux (Android ↔ Linux file, link & text sharing)
- **[PreviewPop](https://github.com/srvdevil/previewpop)** — macOS Quick Look-style Spacebar file preview for Linux
- **[PastePop](https://github.com/srvdevil/pastepop)** — `Win+V` clipboard history popup for Linux
- **[SearchPop](https://github.com/srvdevil/searchpop)** — Mac-style `Super+Space` quick search for Linux
- **[CursorPop](https://github.com/srvdevil/cursorpop)** — macOS-style Shake Mouse Pointer to Locate for Linux (X11)

## License

MIT

SharePop is an independent project. It is not affiliated with or endorsed by Google. Android and Quick Share are trademarks of Google LLC.
