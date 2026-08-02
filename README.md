# pwnagotchi-autocrack

Offline dictionary attack for [Pwnagotchi](https://github.com/jayofelony/pwnagotchi).
When Pwnagotchi captures a handshake, this plugin runs a small local wordlist
(< 50k passwords) against it with `aircrack-ng` and shows any cracked **network
name + password** on the e-ink display, cycling through all hits every few
seconds.

It performs **no active or online attacks**. It only processes `.pcap` files
that Pwnagotchi (via bettercap) has *already* captured — exactly like the
`wpa-sec`, `quickdic` and `fast_dictionary` plugins, except cracking happens
locally instead of being uploaded to an online service.

> ⚠️ **Responsible use.** Only run this against WiFi networks you own or are
> explicitly authorised to test. Cracking passwords of networks you don't have
> permission for is illegal in most jurisdictions. You are responsible for how
> you use this.

---

## Features

- Hooks `on_handshake` and cracks captured handshakes **offline** with `aircrack-ng`.
- **Non-blocking**: all cracking runs on a background worker thread, so the main
  Pwnagotchi/bettercap loop never stalls while a wordlist is running.
- Verifies real handshake material with `scapy` (checks for EAPOL) before wasting
  time, and extracts SSID/BSSID straight from the pcap.
- **SQLite state** so the same BSSID is never cracked twice, plus a human-readable
  potfile.
- **Startup rescan**: on boot it re-queues any pcap in the handshakes dir that
  isn't already in the DB, so nothing is lost across reboots.
- **Web UI** at `http://<pwnagotchi>:8080/plugins/autocrack` — a table of cracked
  networks (SSID / BSSID / password / GPS / time) with clickable map links.
- **GPS correlation**: if a GPS/geo plugin is running, coordinates from its
  `.gps.json` sidecar are stored per crack (great for wardriving / road trips).
- **Display**: SSID on one line, password on the line below, cycling through every
  cracked network every `cycle_seconds` (default 5s), with an optional "gotcha"
  face reaction on each crack.
- Single combined wordlist **or** a folder of `.txt` wordlists.

---

## How it works

```
bettercap captures handshake
        │
        ▼
on_handshake(filename, access_point, ...)   ← fast: just enqueues
        │
        ▼
background worker thread
   ├─ scapy: confirm EAPOL + read SSID/BSSID
   ├─ aircrack-ng -w <wordlist> -b <bssid> <pcap>   (per wordlist, with timeout)
   ├─ on KEY FOUND → store in SQLite + potfile
   └─ push (ssid, password) to the display list
        │
        ▼
on_ui_update → shows net/key lines, cycling every 5s
```

---

## Requirements

- A working Pwnagotchi (tested against the `jayofelony` fork).
- `aircrack-ng` (`apt install aircrack-ng`)
- `scapy` (`apt install python3-scapy` or `pip3 install scapy`)

---

## Installation

### Via the Pwnagotchi plugin manager (recommended — this repo as a source)

Add this repo to your Pwnagotchi's plugin sources, then install `autocrack`
by name — no manual file copying.

1. Add the repo to `main.custom_plugin_repos` in `/etc/pwnagotchi/config.toml`:
   ```toml
   main.custom_plugin_repos = [
       "https://github.com/zpust00/pwn_crack/archive/main.zip",
   ]
   ```
2. Update the plugin index, then install and enable:
   ```bash
   sudo pwnagotchi plugins update
   sudo pwnagotchi plugins list          # 'autocrack' should now appear
   sudo pwnagotchi plugins install autocrack
   sudo pwnagotchi plugins enable autocrack
   ```
3. Install runtime deps (if not already present), add the options block from
   [`config.example.toml`](config.example.toml) to your config, put a wordlist at
   the configured path, then restart:
   ```bash
   sudo apt install -y aircrack-ng python3-scapy
   sudo systemctl restart pwnagotchi
   ```

### Quick (script)

```bash
# on the Pwnagotchi:
git clone https://github.com/zpust00/pwn_crack
cd pwn_crack
sudo ./install.sh
```

### Manual

1. Copy `autocrack.py` to your custom plugins directory:
   ```bash
   sudo mkdir -p /usr/local/share/pwnagotchi/custom-plugins
   sudo cp autocrack.py /usr/local/share/pwnagotchi/custom-plugins/
   ```
2. Install deps:
   ```bash
   sudo apt install -y aircrack-ng python3-scapy
   ```
3. Put a wordlist on the device (see below), e.g. `/root/wordlists/top50k.txt`.
4. Append the config block from [`config.example.toml`](config.example.toml) to
   `/etc/pwnagotchi/config.toml`.
5. Restart:
   ```bash
   sudo systemctl restart pwnagotchi
   ```

---

## Configuration

See [`config.example.toml`](config.example.toml). The important ones:

| Option | Default | Meaning |
|---|---|---|
| `enabled` | – | set `true` to turn the plugin on |
| `wordlist` | `/root/wordlists/top50k.txt` | single combined wordlist file |
| `wordlist_folder` | `""` | optional folder of `*.txt` wordlists (each tried in order) |
| `timeout` | `60` | per-wordlist timeout in seconds (safety net) |
| `show_password` | `true` | show the cracked password on screen (`false` masks it) |
| `cycle_seconds` | `5` | how often the display cycles to the next cracked network |
| `pos_ssid` / `pos_pass` | `[5,91]` / `[5,101]` | screen coordinates of the two lines |
| `rescan_on_start` | `true` | re-queue existing pcaps on boot (survives reboots) |
| `celebrate` | `true` | happy face + status message on each crack |
| `delete_uncracked` | `false` | delete pcaps with no usable handshake |

**Display coordinates** depend on your screen. `[5,91]`/`[5,101]` suit a
2.13" Waveshare V4; if the lines overlap other elements, nudge the `y` values.

---

## Building a wordlist

Use [`build_wordlist.sh`](build_wordlist.sh) to merge a WiFi-specific
password list and a general top-passwords list from
[SecLists](https://github.com/danielmiessler/SecLists) with your own local
extras file (see below):

```bash
# on your workstation:
./build_wordlist.sh top100k.txt
scp top100k.txt pi@10.0.0.2:/root/wordlists/top100k.txt
```

It looks for a local SecLists checkout first (`$SECLISTS`, default
`/usr/share/seclists`); if the files aren't there it downloads just the two
it needs straight from the SecLists repo (set `NO_DOWNLOAD=1` to disable
that). WPA-PSK passphrases are 8–63 chars, so the script filters out
anything shorter, dedups, and caps at `MAX` (default 100000, override with
`MAX=...`).

There's no dedicated Slovenian breach-based list in any public collection.
`build_wordlist.sh` will pick up an optional `si_extras.txt` next to it if
present (one password per line) — a hand-curated set (names, cities, ISP
defaults, keyboard patterns, ...) works better than anything pulled from a
leak. This file is intentionally **not** part of the repo (see
`.gitignore`) — create your own locally with entries relevant to your
target; it's never uploaded anywhere by these scripts.

---

## Workstation cracking (hashcat + GPU)

If your workstation has a GPU, cracking captured handshakes there with
`hashcat` is much faster than running `aircrack-ng` on the Pi itself. Three
extra scripts (not part of the Pwnagotchi plugin, run only on your
workstation) support this:

**Requirements:** `sudo apt install hashcat hcxtools python3-tk`

![gui.py screenshot](screenshot.png)

- **[`gui.py`](gui.py)** — a small Tkinter GUI. Point it at a mounted
  Pwnagotchi SD card (it auto-detects one by looking for
  `*/etc/pwnagotchi/config.toml` under `/media/*/*`) or a folder of pulled
  pcaps. Pick exactly which captured network(s) to target, choose an attack
  (wordlist + rule, mask/brute-force with a charset builder, hybrid
  wordlist+mask, or raw custom `hashcat` arguments), and run it:
  ```bash
  python3 gui.py
  ```
  - Live output plus a real progress bar (parsed from `hashcat`'s
    `--machine-readable` status stream).
  - Every cracked network is recorded in both a persistent
    `crack_history.json` (shown in the GUI, dedup'd) and a plain
    append-only `cracked_passwords.txt` (kept even if the JSON is ever
    reset — the one file you'd grep/glance at later).
  - The per-run working directory (extracted `.22000` hash file) is
    deleted automatically once results are saved, so nothing accumulates
    on disk run after run.
- **[`pull_and_crack.sh`](pull_and_crack.sh)** — the same pull-convert-crack
  pipeline as a headless CLI script, useful for automation:
  ```bash
  ./pull_and_crack.sh              # default wordlist
  ./pull_and_crack.sh -r           # + rockyou.txt (auto-downloaded) + best64 rules
  ./pull_and_crack.sh -m '?d?d?d?d?d?d?d?d'   # mask attack
  ```
- **[`install_to_sd.sh`](install_to_sd.sh)** — deploys the plugin (file +
  wordlist + config block) straight onto a Pwnagotchi SD card that's
  currently mounted on your workstation (e.g. via a card reader), as an
  alternative to the SSH/plugin-manager install paths above. Useful when the
  Pi isn't reachable over the network yet. Auto-detects the mounted card (or
  pass its root path as an argument) and that card's own handshakes
  directory, so it works unmodified for any pwnagotchi.

Both `gui.py` and `pull_and_crack.sh` never touch anything on the SD card
beyond reading the `.pcap` files — all conversion/cracking happens in a
local working directory, so the card can be ejected again as soon as the
"Converting..." step finishes.

The same responsible-use rule applies here as everywhere else in this repo:
only crack handshakes for networks you own or are explicitly authorised to
test. `crack_history.json`, `*.potfile`, pulled pcaps and `rockyou.txt` are
all git-ignored on purpose — they can contain real captured traffic and real
recovered passwords for networks that aren't yours, and must never be
committed.

---

## Where cracked passwords go

- **Display**: `net` / `key` lines, cycling every `cycle_seconds`.
- **Web UI**: `http://<pwnagotchi>:8080/plugins/autocrack` (table with map links).
- **Potfile**: `/root/handshakes/autocrack_cracked.potfile`
  (`bssid \t essid \t password` per line).
- **SQLite**: `/root/autocrack.db` (table `results`, incl. `lat`/`lon`).

---

## Notes & limitations

- `aircrack-ng` is CPU-only; a < 50k list is seconds-to-tens-of-seconds on a Pi
  Zero 2W. For big lists (rockyou etc.) crack offline on a real machine/GPU
  instead — this plugin is meant for a quick "low-hanging fruit" pass on the go.
- If you'd rather use `hashcat -m 22000`, the worker is structured so a second
  backend can be dropped in; PRs welcome.
- Showing plaintext passwords on the screen is a privacy choice — set
  `show_password = false` to mask them.

---

## Credits

Inspired by `quickdic.py` (rossmarks.uk) and
[`fast_dictionary`](https://github.com/nothingbutlucas/pwnagotchi_fast_dictionary)
by nothingbutlucas, and the `wpa-sec` default plugin. Cracking backend:
[aircrack-ng](https://www.aircrack-ng.org/).

## License

GPL-3.0 — see [LICENSE](LICENSE).
