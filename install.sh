#!/usr/bin/env bash
#
# install.sh — install the autocrack plugin on a Pwnagotchi.
# Run ON THE PWNAGOTCHI as root (sudo ./install.sh).
#
set -euo pipefail

PLUGIN_DIR="/usr/local/share/pwnagotchi/custom-plugins"
WORDLIST_DIR="/root/wordlists"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "[*] Installing system dependencies (aircrack-ng, python3-scapy)..."
apt-get update -y
apt-get install -y aircrack-ng python3-scapy || pip3 install scapy

echo "[*] Creating plugin dir: $PLUGIN_DIR"
mkdir -p "$PLUGIN_DIR"
cp "$SCRIPT_DIR/autocrack.py" "$PLUGIN_DIR/autocrack.py"

echo "[*] Creating wordlist dir: $WORDLIST_DIR"
mkdir -p "$WORDLIST_DIR"
if [[ -f "$SCRIPT_DIR/top50k.txt" ]]; then
  cp "$SCRIPT_DIR/top50k.txt" "$WORDLIST_DIR/top50k.txt"
  echo "    copied top50k.txt"
else
  echo "    NOTE: no top50k.txt found next to install.sh."
  echo "          Build one with build_wordlist.sh and copy it to:"
  echo "          $WORDLIST_DIR/top50k.txt"
fi

# Fetch the canonical GPLv3 text if the repo shipped only the notice.
if [[ ! -s "$SCRIPT_DIR/LICENSE" ]] || ! grep -q "GNU GENERAL PUBLIC LICENSE" "$SCRIPT_DIR/LICENSE" 2>/dev/null; then
  echo "[*] (optional) You can fetch the full GPLv3 text with:"
  echo "    curl -o LICENSE https://www.gnu.org/licenses/gpl-3.0.txt"
fi

cat <<'EOF'

[✓] Plugin file installed.

Next steps:
  1) Add the config block from config.example.toml to
     /etc/pwnagotchi/config.toml  (make sure enabled = true).
  2) Make sure a wordlist exists at the path you configured
     (default: /root/wordlists/top50k.txt).
  3) Restart the daemon:
       sudo systemctl restart pwnagotchi

Cracked networks appear on the display (net / key lines) and are also written
to the potfile (default: /root/handshakes/autocrack_cracked.potfile).
EOF
