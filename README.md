# pwnagotchi-autocrack

A little [Pwnagotchi](https://github.com/jayofelony/pwnagotchi) plugin I wrote
that cracks the WiFi handshakes the device already captured — but locally, on
the Pi itself, instead of uploading them to some online service.

The idea is simple: Pwnagotchi wanders around and collects handshakes anyway.
Plugins like `wpa-sec` then send those to a website to be cracked. I didn't
really like that (my captures leaving the device), so I made this one run a
small wordlist against each handshake right there with `aircrack-ng`, and show
the network name + password on the screen if it finds one. That's it — no
uploading, no online anything.

It does **not** do any active or online attacks. It only touches `.pcap` files
that bettercap has *already* saved, exactly like `quickdic` / `fast_dictionary`
do, just offline.

> **Please be sensible with this.** Only run it against WiFi you actually own or
> have permission to test. Cracking other people's networks is illegal pretty
> much everywhere, and that's on you, not me. I mostly built this to learn how
> WPA handshakes and `aircrack-ng` work.

## What it actually does

- When a handshake is captured (`on_handshake`) it throws the pcap onto a queue
  and a background thread does the cracking, so the main Pwnagotchi loop never
  freezes while a wordlist is running. That non-blocking part was the whole
  point — my first version stalled the UI and it drove me nuts.
- Before wasting time it checks the pcap with `scapy` to make sure there's real
  EAPOL material in there, and grabs the SSID/BSSID out of it.
- It keeps a small SQLite DB so it never cracks the same network twice, plus a
  plain-text potfile you can just read.
- On boot it re-scans the handshakes folder and re-queues anything it hasn't
  seen yet, so a reboot doesn't lose your queue.
- There's a tiny web page at `http://<pwnagotchi>:8080/plugins/autocrack` — just
  a table of what got cracked (SSID / BSSID / password / GPS / time). If you run
  a GPS plugin it'll even save coordinates, which is fun for road trips.
- On the display it shows the SSID on one line and the password below it, and
  cycles through all the cracked ones every few seconds.

## How it fits together

```
bettercap captures a handshake
        │
        ▼
on_handshake(...)            ← fast, just adds it to the queue
        │
        ▼
background worker thread
   ├─ scapy: is there really an EAPOL handshake? get SSID/BSSID
   ├─ aircrack-ng -w <wordlist> -b <bssid> <pcap>
   ├─ if KEY FOUND → save to SQLite + potfile
   └─ push (ssid, password) to the display list
        │
        ▼
on_ui_update → shows the net/key lines, cycling every 5s
```

## What you need

- A working Pwnagotchi. I tested on the `jayofelony` fork.
- `aircrack-ng` — `apt install aircrack-ng`
- `scapy` — `apt install python3-scapy` (or `pip3 install scapy`)

## Installing it

### Easiest: through the Pwnagotchi plugin manager

Add this repo as a plugin source in `/etc/pwnagotchi/config.toml`:

```toml
main.custom_plugin_repos = [
    "https://github.com/zpust00/pwn_crack/archive/main.zip",
]
```

then:

```bash
sudo pwnagotchi plugins update
sudo pwnagotchi plugins list          # you should see 'autocrack'
sudo pwnagotchi plugins install autocrack
sudo pwnagotchi plugins enable autocrack
```

After that install the deps, drop in the config from `config.example.toml`, put
a wordlist where you pointed it, and restart:

```bash
sudo apt install -y aircrack-ng python3-scapy
sudo systemctl restart pwnagotchi
```

### Or just clone and run the script

```bash
git clone https://github.com/zpust00/pwn_crack
cd pwn_crack
sudo ./install.sh
```

### Or do it by hand

1. Copy the plugin in:
   ```bash
   sudo mkdir -p /usr/local/share/pwnagotchi/custom-plugins
   sudo cp autocrack.py /usr/local/share/pwnagotchi/custom-plugins/
   ```
2. Install the deps (above).
3. Put a wordlist on the device, e.g. `/root/wordlists/top50k.txt`.
4. Paste the block from [`config.example.toml`](config.example.toml) into
   `/etc/pwnagotchi/config.toml`.
5. `sudo systemctl restart pwnagotchi`.

## Config

Everything lives in [`config.example.toml`](config.example.toml). The ones you
actually care about:

| Option | Default | What it does |
|---|---|---|
| `enabled` | – | `true` to turn it on |
| `wordlist` | `/root/wordlists/top50k.txt` | your wordlist file |
| `wordlist_folder` | `""` | a folder of `*.txt` lists instead (tried in order) |
| `timeout` | `60` | seconds per wordlist, just a safety net |
| `show_password` | `true` | set `false` if you don't want passwords on the screen |
| `cycle_seconds` | `5` | how fast the display cycles between cracked networks |
| `pos_ssid` / `pos_pass` | `[5,91]` / `[5,101]` | where the two lines sit on screen |
| `rescan_on_start` | `true` | re-queue old pcaps on boot |
| `celebrate` | `true` | happy face + message when it cracks something |
| `delete_uncracked` | `false` | delete pcaps that had no usable handshake |

Those screen coordinates are for a 2.13" Waveshare V4, which is what I have. If
the text overlaps other stuff on your screen, just nudge the `y` values.

## Making a wordlist

Keep it small so it finishes fast on a Pi. I use
[`build_wordlist.sh`](build_wordlist.sh), which merges a WiFi-specific list and
a general top-passwords list from
[SecLists](https://github.com/danielmiessler/SecLists) with an optional local
extras file:

```bash
./build_wordlist.sh top100k.txt
scp top100k.txt pi@10.0.0.2:/root/wordlists/top100k.txt
```

It looks for a local SecLists checkout first (`$SECLISTS`, default
`/usr/share/seclists`) and downloads only the two files it needs if they're not
there (`NO_DOWNLOAD=1` turns that off). WPA passwords are 8–63 chars so it drops
anything shorter, dedups, and caps at `MAX` (default 100000).

There's no good public Slovenian password list anywhere, so the script will pick
up a `si_extras.txt` next to it if you make one (one password per line — names,
towns, ISP defaults, keyboard patterns, that kind of thing). Honestly a
hand-made list works better than anything from a leak. That file is
**git-ignored on purpose** — make your own, it never gets uploaded.

## Cracking on your computer instead (hashcat + GPU)

`aircrack-ng` on a Pi is CPU-only and slow for big lists, so for anything
serious I crack on my laptop with `hashcat`. There are a few extra scripts here
for that — they're **not** part of the plugin, you only run them on your own
machine.

You'll need: `sudo apt install hashcat hcxtools python3-tk`

![gui.py screenshot](screenshot.png)

- **[`gui.py`](gui.py)** — a small Tkinter GUI. Point it at a mounted Pwnagotchi
  SD card (it auto-finds one) or a folder of pcaps, pick which network(s) to
  target, choose an attack (wordlist+rules, mask/brute-force with a charset
  builder, hybrid, or raw hashcat args) and go. It has live output, a real
  progress bar (parsed from hashcat's machine-readable status), saves every hit
  to `crack_history.json` and an append-only `cracked_passwords.txt`, and
  cleans up its working files afterwards.
- **[`pull_and_crack.sh`](pull_and_crack.sh)** — same pull → convert → crack
  pipeline but headless, for automation:
  ```bash
  ./pull_and_crack.sh              # default wordlist
  ./pull_and_crack.sh -r           # + rockyou + best64 rules
  ./pull_and_crack.sh -m '?d?d?d?d?d?d?d?d'   # mask attack
  ```
- **[`install_to_sd.sh`](install_to_sd.sh)** — copies the plugin + wordlist +
  config straight onto a mounted SD card, for when the Pi isn't on the network
  yet.

Neither `gui.py` nor `pull_and_crack.sh` writes anything to the SD card — they
only read the pcaps and do everything in a local working dir, so you can eject
the card as soon as it says "Converting...". And again: `crack_history.json`,
potfiles, pulled pcaps and rockyou are all git-ignored because they can hold
real traffic and real passwords — don't commit those.

## Where the cracked passwords end up

- **Screen** — the net/key lines, cycling.
- **Web page** — `http://<pwnagotchi>:8080/plugins/autocrack`.
- **Potfile** — `/root/handshakes/autocrack_cracked.potfile` (`bssid \t essid \t password`).
- **SQLite** — `/root/autocrack.db`, table `results` (has `lat`/`lon` too).

## Known limitations

- It's CPU-only on the Pi, so a <50k list is fine (seconds to tens of seconds on
  a Pi Zero 2W) but don't try to run rockyou on it — use the hashcat scripts on
  a real machine for that. This plugin is meant for a quick "grab the obvious
  ones" pass while you're out.
- I wrote the worker so a second backend (`hashcat -m 22000`) could be dropped
  in later. Haven't done it yet.
- Showing passwords in plaintext on the display is obviously a privacy thing —
  set `show_password = false` to hide them.

## Credits

I learned a lot from reading `quickdic.py` (rossmarks.uk),
[`fast_dictionary`](https://github.com/nothingbutlucas/pwnagotchi_fast_dictionary)
by nothingbutlucas, and the built-in `wpa-sec` plugin. Cracking is all
[aircrack-ng](https://www.aircrack-ng.org/) doing the real work.

## License

GPL-3.0 — see [LICENSE](LICENSE).
