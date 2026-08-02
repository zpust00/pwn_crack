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

Keep it small (< 50k) so cracking finishes fast on a Pi Zero. Use
[`build_wordlist.sh`](build_wordlist.sh) to merge the most probable passwords
from [SecLists](https://github.com/danielmiessler/SecLists) plus your own
[`si_extras.txt`](si_extras.txt):

```bash
# on your workstation (needs SecLists, e.g. `apt install seclists`):
./build_wordlist.sh top50k.txt
scp top50k.txt pi@10.0.0.2:/root/wordlists/top50k.txt
```

WPA-PSK passphrases are 8–63 chars, so the script filters out anything shorter
than 8, dedups, and caps at `MAX` (default 50000).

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
