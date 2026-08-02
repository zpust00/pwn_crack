#!/usr/bin/env bash
#
# install_to_sd.sh — installs the autocrack plugin directly onto a Pwnagotchi
# SD card mounted on your workstation (e.g. via a card reader), as an
# alternative to the SSH/plugin-manager install paths in the README. Useful
# when the Pi isn't reachable over the network yet.
#
# Usage:
#   sudo bash install_to_sd.sh [path-to-sd-card-root]
#
# If no path is given, it auto-detects a mounted card by looking for
# */etc/pwnagotchi/config.toml under /media/*/* (or /run/media/*/*).
#
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"

ROOT="${1:-}"
if [[ -z "$ROOT" ]]; then
  for cfg in /media/*/*/etc/pwnagotchi/config.toml /run/media/*/*/etc/pwnagotchi/config.toml; do
    if [[ -f "$cfg" ]]; then
      ROOT="$(dirname "$(dirname "$(dirname "$cfg")")")"
      break
    fi
  done
fi
if [[ -z "$ROOT" || ! -d "$ROOT/etc/pwnagotchi" ]]; then
  echo "ERROR: couldn't find a mounted Pwnagotchi SD card." >&2
  echo "       Mount it first, or pass the root path explicitly:" >&2
  echo "         sudo bash install_to_sd.sh /media/\$USER/rootfs" >&2
  exit 1
fi
echo "[*] Using SD card root: $ROOT"

CONFIG="$ROOT/etc/pwnagotchi/config.toml"
WORDLIST_NAME="top100k.txt"
if [[ ! -f "$SRC/$WORDLIST_NAME" ]]; then
  WORDLIST_NAME="top50k.txt"
fi

# Match this card's own bettercap handshakes path instead of assuming one.
HANDSHAKES_DIR="$(grep -oP '^bettercap\.handshakes\s*=\s*"\K[^"]+' "$CONFIG" 2>/dev/null || true)"
HANDSHAKES_DIR="${HANDSHAKES_DIR:-/root/handshakes}"
echo "[*] Handshakes dir on this card: $HANDSHAKES_DIR"

if grep -q "main.plugins.autocrack" "$CONFIG"; then
  echo "autocrack config already present in $CONFIG — skipping config append."
else
  echo "[*] Installing plugin file..."
  mkdir -p "$ROOT/usr/local/share/pwnagotchi/custom-plugins"
  cp "$SRC/autocrack.py" "$ROOT/usr/local/share/pwnagotchi/custom-plugins/autocrack.py"

  echo "[*] Installing wordlist..."
  mkdir -p "$ROOT/root/wordlists"
  if [[ -f "$SRC/$WORDLIST_NAME" ]]; then
    cp "$SRC/$WORDLIST_NAME" "$ROOT/root/wordlists/$WORDLIST_NAME"
  else
    echo "    NOTE: no wordlist found next to this script."
    echo "          Build one first: ./build_wordlist.sh $WORDLIST_NAME"
  fi

  echo "[*] Appending config block to config.toml..."
  cat >> "$CONFIG" <<EOF

# --- autocrack plugin ---------------------------------------------------------
main.plugins.autocrack.enabled = true
main.plugins.autocrack.handshakes_dir = "$HANDSHAKES_DIR"
main.plugins.autocrack.wordlist = "/root/wordlists/$WORDLIST_NAME"
main.plugins.autocrack.wordlist_folder = ""
main.plugins.autocrack.timeout = 60
main.plugins.autocrack.db_path = "/root/autocrack.db"
main.plugins.autocrack.potfile = "$HANDSHAKES_DIR/autocrack_cracked.potfile"
main.plugins.autocrack.show_password = true
main.plugins.autocrack.cycle_seconds = 5
main.plugins.autocrack.pos_ssid = [5, 91]
main.plugins.autocrack.pos_pass = [5, 101]
main.plugins.autocrack.rescan_on_start = true
main.plugins.autocrack.celebrate = true
main.plugins.autocrack.delete_uncracked = false
EOF

  chown -R root:root "$ROOT/usr/local/share/pwnagotchi/custom-plugins/autocrack.py" "$ROOT/root/wordlists"
  echo "[✓] Plugin + wordlist + config installed on SD card."
fi

echo
echo "Still needed AFTER the pwnagotchi boots back up (needs network, can't be done offline):"
echo "  ssh pi@<pwnagotchi-ip>"
echo "  sudo apt install -y aircrack-ng python3-scapy"
echo "  sudo systemctl restart pwnagotchi"
