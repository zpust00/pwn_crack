#!/usr/bin/env bash
#
# build_wordlist.sh — assemble a single deduplicated WPA wordlist (<= MAX
# lines) from a WiFi-specific SecLists list, a general top-passwords list,
# and your own local extras (si_extras.txt).
#
# Run this on your workstation (not on the Pwnagotchi). The result is used
# directly by gui.py / pull_and_crack.sh, or can be copied to the Pi:
#   scp top100k.txt pi@10.0.0.2:/root/wordlists/top100k.txt
#
# Sources, in order of preference:
#   1. A local SecLists checkout ($SECLISTS, default /usr/share/seclists —
#      e.g. `sudo apt install seclists` on Kali, or a manual git clone).
#   2. If not found locally, the same files are downloaded directly from
#      the SecLists GitHub repo (set NO_DOWNLOAD=1 to disable this).
#
# Usage:
#   ./build_wordlist.sh [output.txt]
# Env overrides:
#   MAX=100000               max number of passwords to keep
#   SECLISTS=/path/to/dir    local SecLists checkout
#   NO_DOWNLOAD=1            don't fetch missing sources from GitHub
#
set -euo pipefail

OUT="${1:-top100k.txt}"
MAX="${MAX:-100000}"
SECLISTS="${SECLISTS:-/usr/share/seclists}"
NO_DOWNLOAD="${NO_DOWNLOAD:-0}"
EXTRA="$(cd "$(dirname "$0")" && pwd)/si_extras.txt"
RAW_BASE="https://raw.githubusercontent.com/danielmiessler/SecLists/master"

TMP="$(mktemp)"
WORKDIR="$(mktemp -d)"
trap 'rm -f "$TMP"; rm -rf "$WORKDIR"' EXIT

# relative path (under SecLists root) -> output filename used locally
declare -A sources=(
  ["Passwords/WiFi-WPA/probable-v2-wpa-top4800.txt"]="wifi_wpa.txt"
  ["Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt"]="common_top100k.txt"
)

: > "$TMP"
for rel in "${!sources[@]}"; do
  local_path="$SECLISTS/$rel"
  dest="$WORKDIR/${sources[$rel]}"
  if [[ -f "$local_path" ]]; then
    echo "[+] local: $local_path"
    cp "$local_path" "$dest"
  elif [[ "$NO_DOWNLOAD" != "1" ]]; then
    echo "[+] downloading: $rel"
    if curl -fsSL -o "$dest" "$RAW_BASE/$rel"; then
      :
    else
      echo "[!] download failed (skipped): $rel" >&2
      continue
    fi
  else
    echo "[!] missing (skipped, NO_DOWNLOAD=1): $rel" >&2
    continue
  fi
  cat "$dest" >> "$TMP"
done

# Local extras (SI classics + ISP defaults + your own additions).
if [[ -f "$EXTRA" ]]; then
  echo "[+] $EXTRA (local extras)"
  cat "$EXTRA" >> "$TMP"
fi

# WPA-PSK passphrases are 8..63 chars. Filter, dedup (stable), cap at MAX.
awk 'length($0) >= 8 && length($0) <= 63' "$TMP" \
  | awk '!seen[$0]++' \
  | head -n "$MAX" > "$OUT"

echo "[✓] wrote $OUT : $(wc -l < "$OUT") passwords"
