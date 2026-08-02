#!/usr/bin/env bash
#
# pull_and_crack.sh — pull captured handshakes off a mounted pwnagotchi SD
# card and crack them locally with hashcat (GPU) instead of aircrack-ng on
# the Pi. Built for speed (CTF use).
#
# Usage:
#   ./pull_and_crack.sh                      # auto-detect SD card, use default wordlist
#   ./pull_and_crack.sh -w /path/to/list.txt  # use a specific wordlist
#   ./pull_and_crack.sh -r                    # also try rockyou.txt (downloads once, ~130MB)
#   ./pull_and_crack.sh -m '?d?d?d?d?d?d?d?d' # mask attack instead of/in addition to wordlist
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="$HERE/pulled_$(date +%Y%m%d_%H%M%S)"
DEFAULT_WORDLIST="$HERE/top100k.txt"
ROCKYOU_URL="https://raw.githubusercontent.com/brannondorsey/naive-hashcat/master/dicts/rockyou.txt"
ROCKYOU_PATH="$HERE/rockyou.txt"

WORDLIST="$DEFAULT_WORDLIST"
USE_ROCKYOU=0
MASK=""

while getopts "w:rm:h" opt; do
  case "$opt" in
    w) WORDLIST="$OPTARG" ;;
    r) USE_ROCKYOU=1 ;;
    m) MASK="$OPTARG" ;;
    h) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) exit 1 ;;
  esac
done

command -v hashcat >/dev/null || { echo "ERROR: hashcat not installed (sudo apt install hashcat)"; exit 1; }
command -v hcxpcapngtool >/dev/null || { echo "ERROR: hcxpcapngtool not installed (sudo apt install hcxtools)"; exit 1; }

echo "[*] Looking for a mounted pwnagotchi SD card..."
CARD_ROOT=""
for cfg in /media/*/*/etc/pwnagotchi/config.toml /run/media/*/*/etc/pwnagotchi/config.toml; do
  if [[ -f "$cfg" ]]; then
    CARD_ROOT="$(dirname "$(dirname "$(dirname "$cfg")")")"
    break
  fi
done
if [[ -z "$CARD_ROOT" ]]; then
  echo "ERROR: no mounted pwnagotchi SD card found (looked for */etc/pwnagotchi/config.toml under /media/*/*)."
  echo "       Mount the card first, then re-run."
  exit 1
fi
echo "    found: $CARD_ROOT"

HANDSHAKES_DIR="$CARD_ROOT/home/pi/handshakes"
if [[ ! -d "$HANDSHAKES_DIR" ]]; then
  echo "ERROR: $HANDSHAKES_DIR not found on the card."
  exit 1
fi

mkdir -p "$OUT_DIR"
echo "[*] Copying pcaps from $HANDSHAKES_DIR -> $OUT_DIR"
find "$HANDSHAKES_DIR" -maxdepth 1 \( -iname '*.pcap' -o -iname '*.pcapng' \) -exec cp {} "$OUT_DIR/" \;
N=$(find "$OUT_DIR" -maxdepth 1 \( -iname '*.pcap' -o -iname '*.pcapng' \) | wc -l)
echo "    copied $N pcap(s)"
if [[ "$N" -eq 0 ]]; then
  echo "Nothing to crack."
  exit 0
fi

HASHFILE="$OUT_DIR/handshakes.22000"
echo "[*] Converting to hashcat 22000 format..."
hcxpcapngtool -o "$HASHFILE" "$OUT_DIR"/*.pcap "$OUT_DIR"/*.pcapng 2>/dev/null || true
if [[ ! -s "$HASHFILE" ]]; then
  echo "No crackable WPA handshakes/PMKIDs found in the captured pcaps."
  exit 0
fi
HCOUNT=$(grep -c '^WPA' "$HASHFILE" || true)
echo "    $HCOUNT hash(es) extracted -> $HASHFILE"

POTFILE="$HERE/hashcat.potfile"

run_hashcat() {
  echo "[*] $1"
  shift
  hashcat -m 22000 -a 0 --potfile-path="$POTFILE" -O "$HASHFILE" "$@" || true
}

if [[ -n "$MASK" ]]; then
  run_hashcat "mask attack: $MASK" -a 3 "$MASK"
fi

if [[ -f "$WORDLIST" ]]; then
  run_hashcat "wordlist: $WORDLIST" "$WORDLIST"
else
  echo "[!] wordlist not found: $WORDLIST (skipping)"
fi

if [[ "$USE_ROCKYOU" -eq 1 ]]; then
  if [[ ! -f "$ROCKYOU_PATH" ]]; then
    echo "[*] Downloading rockyou.txt (one-time, ~130MB)..."
    curl -sS -L -o "$ROCKYOU_PATH" "$ROCKYOU_URL"
  fi
  run_hashcat "rockyou.txt (+ best64 rules)" "$ROCKYOU_PATH" -r /usr/share/hashcat/rules/best64.rule
fi

echo
echo "=== Cracked ==="
hashcat -m 22000 --potfile-path="$POTFILE" --show "$HASHFILE" || echo "(none yet)"
