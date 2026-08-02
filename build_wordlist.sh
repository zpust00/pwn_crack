#!/usr/bin/env bash
#
# build_wordlist.sh — assemble a single deduplicated WPA wordlist (< 50k lines)
# from several SecLists sources plus your own local extras.
#
# Run this on your workstation (NOT on the RPi), then copy the resulting file
# to the Pwnagotchi, e.g.:
#   scp top50k.txt pi@10.0.0.2:/root/wordlists/top50k.txt
#
# Usage:
#   ./build_wordlist.sh [output.txt]
# Env overrides:
#   MAX=50000               max number of passwords to keep
#   SECLISTS=/path/to/dir   SecLists checkout (default: /usr/share/seclists)
#
set -euo pipefail

OUT="${1:-top50k.txt}"
MAX="${MAX:-50000}"
SECLISTS="${SECLISTS:-/usr/share/seclists}"
EXTRA="si_extras.txt"          # optional local file with your own entries
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

# Candidate sources (missing ones are skipped with a warning).
sources=(
  "$SECLISTS/Passwords/Common-Credentials/10-million-password-list-top-10000.txt"
  "$SECLISTS/Passwords/Common-Credentials/darkweb2017-top10000.txt"
  "$SECLISTS/Passwords/WiFi/WiFi-WPA-probable-v2.txt"
  "$SECLISTS/Passwords/WiFi/router-passwords.txt"
  "$SECLISTS/Passwords/Default-Credentials/default-passwords.txt"
)

: > "$TMP"
for f in "${sources[@]}"; do
  if [[ -f "$f" ]]; then
    echo "[+] $f"
    cat "$f" >> "$TMP"
  else
    echo "[!] missing (skipped): $f" >&2
  fi
done

# Local extras (SI classics + ISP defaults). Create si_extras.txt next to this
# script to add your own; a starter file is provided in the repo.
if [[ -f "$EXTRA" ]]; then
  echo "[+] $EXTRA (local extras)"
  cat "$EXTRA" >> "$TMP"
fi

# WPA-PSK passphrases are 8..63 chars. Filter, dedup (stable), cap at MAX.
awk 'length($0) >= 8 && length($0) <= 63' "$TMP" \
  | awk '!seen[$0]++' \
  | head -n "$MAX" > "$OUT"

echo "[✓] wrote $OUT : $(wc -l < "$OUT") passwords"
