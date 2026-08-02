#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# autocrack.py — Pwnagotchi plugin
#
# Offline dictionary attack against handshakes that Pwnagotchi has ALREADY
# captured (via bettercap). This plugin performs NO active/online attacks: it
# only processes existing .pcap files, exactly like the wpa-sec / quickdic /
# fast_dictionary plugins, except cracking is done locally with aircrack-ng.
#
# Features:
#   - non-blocking background worker (never stalls the main loop)
#   - scapy EAPOL verification + SSID/BSSID extraction
#   - SQLite dedup + human-readable potfile
#   - startup rescan of the handshakes dir (survives reboots)
#   - web UI table at /plugins/autocrack (SSID / BSSID / password / GPS / time)
#   - GPS correlation (reads the gps plugin's .gps.json sidecar)
#   - e-ink display: SSID + password on two lines, cycling every N seconds
#   - optional "gotcha" face reaction on a crack
#
# Responsible use: only run this against networks you own or are explicitly
# authorised to test. You are responsible for how you use it.
#
# License: GPL-3.0 (matches Pwnagotchi, which this plugin imports).

from pwnagotchi import plugins
import pwnagotchi.ui.fonts as fonts
from pwnagotchi.ui.components import LabeledValue
from pwnagotchi.ui.view import BLACK

import logging
import os
import re
import json
import html
import time
import queue
import shutil
import sqlite3
import threading
import subprocess

try:
    from scapy.all import rdpcap
    from scapy.layers.dot11 import Dot11, Dot11Elt
    HAS_SCAPY = True
except Exception:
    HAS_SCAPY = False


TAG = "[AUTOCRACK]"
KEY_FOUND_RE = re.compile(r"KEY FOUND!\s*\[\s*(.+?)\s*\]")


def log(msg, level="info"):
    getattr(logging, level, logging.info)(f"{TAG} {msg}")


class AutoCrack(plugins.Plugin):
    __author__ = "zan"
    __version__ = "1.1.0"
    __license__ = "GPL3"
    __description__ = (
        "Offline dictionary attack on captured handshakes using aircrack-ng, "
        "with startup rescan, a web UI, GPS correlation and a cycling "
        "SSID/password display. No active/online attacks."
    )
    __dependencies__ = {"apt": ["aircrack-ng"], "pip": ["scapy"]}

    def __init__(self):
        self.ready = False
        self.cfg = {}

        self._q = queue.Queue()
        self._worker = None
        self._stop = threading.Event()
        self._lock = threading.Lock()

        self._db = None
        self._aircrack = None

        # display state (guarded by self._lock)
        self._cracked = []          # list of (ssid, password)
        self._total = 0
        self._cracked_count = 0
        self._cycle_idx = 0
        self._last_cycle = 0.0

        # face-flash state
        self._flash_ssid = None
        self._flash_until = 0.0

    # ------------------------------------------------------------------ #
    # lifecycle
    # ------------------------------------------------------------------ #
    def on_loaded(self):
        self.cfg = {
            "handshakes_dir": self.options.get("handshakes_dir", "/root/handshakes"),
            "wordlist": self.options.get("wordlist", "/root/wordlists/top50k.txt"),
            "wordlist_folder": self.options.get("wordlist_folder", ""),
            "db_path": self.options.get("db_path", "/root/autocrack.db"),
            "potfile": self.options.get(
                "potfile", "/root/handshakes/autocrack_cracked.potfile"
            ),
            "aircrack_bin": self.options.get("aircrack_bin", "aircrack-ng"),
            "timeout": int(self.options.get("timeout", 60)),
            "delete_uncracked": bool(self.options.get("delete_uncracked", False)),
            "rescan_on_start": bool(self.options.get("rescan_on_start", True)),
            "celebrate": bool(self.options.get("celebrate", True)),
            "show_password": bool(self.options.get("show_password", True)),
            "cycle_seconds": int(self.options.get("cycle_seconds", 5)),
            "pos_ssid": self.options.get("pos_ssid", [5, 91]),
            "pos_pass": self.options.get("pos_pass", [5, 101]),
        }

        if not HAS_SCAPY:
            log("scapy not available (pip install scapy). Plugin disabled.", "error")
            return

        self._aircrack = shutil.which(self.cfg["aircrack_bin"])
        if not self._aircrack:
            log("aircrack-ng not found (apt install aircrack-ng). Plugin disabled.",
                "error")
            return

        if not self._wordlists():
            log(f"No wordlist found at {self.cfg['wordlist']} or folder "
                f"{self.cfg['wordlist_folder']!r}. Plugin disabled.", "error")
            return

        try:
            self._db = sqlite3.connect(self.cfg["db_path"], check_same_thread=False)
            self._db.execute(
                """CREATE TABLE IF NOT EXISTS results (
                       bssid      TEXT PRIMARY KEY,
                       essid      TEXT,
                       pcap       TEXT,
                       status     TEXT NOT NULL,
                       password   TEXT,
                       lat        REAL,
                       lon        REAL,
                       updated_at INTEGER NOT NULL
                   )"""
            )
            # defensive migration for pre-1.1 databases
            for col in ("lat REAL", "lon REAL"):
                try:
                    self._db.execute(f"ALTER TABLE results ADD COLUMN {col}")
                except Exception:
                    pass
            self._db.commit()
        except Exception as e:
            log(f"DB init failed: {e}. Plugin disabled.", "error")
            return

        self._load_state()

        self._worker = threading.Thread(target=self._worker_loop, daemon=True)
        self._worker.start()

        if self.cfg["rescan_on_start"]:
            self._enqueue_existing()

        self.ready = True
        log(f"ready. aircrack={self._aircrack}, wordlists={len(self._wordlists())}, "
            f"already cracked={self._cracked_count}")

    def on_unload(self, ui):
        self._stop.set()
        try:
            self._q.put_nowait(None)
        except Exception:
            pass
        if self._worker:
            self._worker.join(timeout=5)
        if self._db:
            try:
                self._db.close()
            except Exception:
                pass
        for el in ("ac_ssid", "ac_pass"):
            try:
                ui.remove_element(el)
            except Exception:
                pass
        log("unloaded")

    # ------------------------------------------------------------------ #
    # UI
    # ------------------------------------------------------------------ #
    def on_ui_setup(self, ui):
        xs, ys = self.cfg["pos_ssid"]
        xp, yp = self.cfg["pos_pass"]
        ui.add_element(
            "ac_ssid",
            LabeledValue(color=BLACK, label="net", value="-",
                         position=(int(xs), int(ys)),
                         label_font=fonts.Bold, text_font=fonts.Small),
        )
        ui.add_element(
            "ac_pass",
            LabeledValue(color=BLACK, label="key", value="-",
                         position=(int(xp), int(yp)),
                         label_font=fonts.Bold, text_font=fonts.Small),
        )

    def on_ui_update(self, ui):
        if not self.ready:
            return

        # face flash on a fresh crack
        with self._lock:
            flash = self._flash_ssid
            funtil = self._flash_until
        if flash:
            if time.time() < funtil:
                ui.set("face", "(ᵔ◡ᵔ)")
                ui.set("status", f"cracked {flash[:16]}!")
            else:
                with self._lock:
                    self._flash_ssid = None

        with self._lock:
            total = self._total
            cracked_n = self._cracked_count
            entries = list(self._cracked)
            now = time.time()
            if entries and (now - self._last_cycle) >= self.cfg["cycle_seconds"]:
                self._cycle_idx = (self._cycle_idx + 1) % len(entries)
                self._last_cycle = now
            idx = self._cycle_idx if entries else 0

        if not entries:
            ui.set("ac_ssid", f"{cracked_n}/{total}")
            ui.set("ac_pass", "-")
            return

        ssid, pw = entries[idx % len(entries)]
        ssid_disp = (ssid or "?")[:20]
        pw_disp = (pw or "")[:20] if self.cfg["show_password"] \
            else "*" * min(len(pw or ""), 8)
        if len(entries) > 1:
            ssid_disp = f"{ssid_disp} ({idx + 1}/{len(entries)})"

        ui.set("ac_ssid", ssid_disp)
        ui.set("ac_pass", pw_disp)

    # ------------------------------------------------------------------ #
    # web UI  ->  http://<pwnagotchi>:8080/plugins/autocrack
    # ------------------------------------------------------------------ #
    def on_webhook(self, path, request):
        if not self.ready or self._db is None:
            return "<html><body><h2>autocrack</h2><p>plugin not ready</p></body></html>"
        if path and path not in ("/", ""):
            return "<html><body><p>not found</p></body></html>"
        try:
            rows = self._db.execute(
                """SELECT essid, bssid, password, lat, lon, updated_at
                   FROM results WHERE status='cracked'
                   ORDER BY updated_at DESC"""
            ).fetchall()
        except Exception as e:
            return f"<html><body><p>db error: {html.escape(str(e))}</p></body></html>"
        return self._render_html(rows)

    @staticmethod
    def _render_html(rows):
        body = [
            "<!doctype html><html><head><meta charset='utf-8'>",
            "<title>autocrack</title>",
            "<style>",
            "body{font-family:monospace;background:#111;color:#eee;padding:16px}",
            "h2{margin:0 0 12px}",
            "table{border-collapse:collapse;width:100%}",
            "th,td{border:1px solid #444;padding:6px 10px;text-align:left}",
            "th{background:#222}tr:nth-child(even){background:#191919}",
            "a{color:#6cf}.muted{color:#888}",
            "</style></head><body>",
            f"<h2>autocrack — {len(rows)} cracked</h2>",
            "<table><tr><th>#</th><th>SSID</th><th>BSSID</th>"
            "<th>password</th><th>GPS</th><th>when</th></tr>",
        ]
        for i, (essid, bssid, pw, lat, lon, ts) in enumerate(rows, 1):
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(ts or 0))
            if lat is not None and lon is not None:
                gps = (f"<a href='https://www.google.com/maps?q={lat},{lon}' "
                       f"target='_blank'>{lat:.5f},{lon:.5f}</a>")
            else:
                gps = "<span class='muted'>-</span>"
            body.append(
                "<tr>"
                f"<td>{i}</td>"
                f"<td>{html.escape(essid or '?')}</td>"
                f"<td>{html.escape(bssid or '')}</td>"
                f"<td>{html.escape(pw or '')}</td>"
                f"<td>{gps}</td>"
                f"<td class='muted'>{when}</td>"
                "</tr>"
            )
        body.append("</table></body></html>")
        return "".join(body)

    # ------------------------------------------------------------------ #
    # handshake hook — MUST stay fast: only enqueue
    # ------------------------------------------------------------------ #
    def on_handshake(self, agent, filename, access_point, client_station):
        if not self.ready:
            return
        try:
            bssid = None
            essid = ""
            if isinstance(access_point, dict):
                bssid = access_point.get("mac")
                essid = access_point.get("hostname", "") or ""
            if bssid:
                bssid = bssid.lower()
                row = self._db.execute(
                    "SELECT status FROM results WHERE bssid=?", (bssid,)
                ).fetchone()
                if row and row[0] in ("cracked", "not_cracked"):
                    return
            self._q.put((filename, bssid, essid))
            log(f"queued {os.path.basename(filename)} (bssid={bssid}, essid={essid})",
                "debug")
        except Exception as e:
            log(f"on_handshake error: {e}", "error")

    # ------------------------------------------------------------------ #
    # worker
    # ------------------------------------------------------------------ #
    def _worker_loop(self):
        while not self._stop.is_set():
            item = self._q.get()
            if item is None:
                break
            filename, bssid_hint, essid_hint = item
            try:
                self._process(filename, bssid_hint, essid_hint)
            except Exception as e:
                log(f"worker error on {filename}: {e}", "error")
            finally:
                self._q.task_done()

    def _process(self, filename, bssid_hint, essid_hint):
        if not os.path.isfile(filename):
            log(f"pcap missing: {filename}", "debug")
            return

        ssids, bssids = self._find_ssids_bssids(filename)
        if essid_hint and essid_hint not in ssids:
            ssids.insert(0, essid_hint)
        if bssid_hint and bssid_hint not in bssids:
            bssids.insert(0, bssid_hint)

        if not ssids and not bssids:
            log(f"no SSID/BSSID in {filename}", "debug")
            if self.cfg["delete_uncracked"]:
                self._safe_remove(filename)
            return

        primary_bssid = bssids[0] if bssids else None
        primary_ssid = ssids[0] if ssids else ""

        # dedup (covers both live captures and startup rescan)
        if primary_bssid:
            row = self._db.execute(
                "SELECT status FROM results WHERE bssid=?", (primary_bssid,)
            ).fetchone()
            if row and row[0] in ("cracked", "not_cracked"):
                return

        if not self._has_eapol(filename):
            log(f"no EAPOL in {filename}", "debug")
            if self.cfg["delete_uncracked"]:
                self._safe_remove(filename)
            return

        lat, lon = self._read_gps(filename)

        for b in bssids:
            pw = self._aircrack_try(filename, b, mode="bssid")
            if pw:
                self._record(b, primary_ssid, filename, "cracked", pw, lat, lon)
                self._on_crack(primary_ssid or b, pw)
                return

        for s in ssids:
            pw = self._aircrack_try(filename, s, mode="essid")
            if pw:
                key = primary_bssid or s
                self._record(key, s, filename, "cracked", pw, lat, lon)
                self._on_crack(s, pw)
                return

        if primary_bssid:
            self._record(primary_bssid, primary_ssid, filename,
                         "not_cracked", None, lat, lon)
        log(f"not cracked: {primary_ssid or primary_bssid}", "info")

    # ------------------------------------------------------------------ #
    # aircrack-ng
    # ------------------------------------------------------------------ #
    def _aircrack_try(self, pcap, target, mode="bssid"):
        arg = "-b" if mode == "bssid" else "-e"
        for wl in self._wordlists():
            cmd = [self._aircrack, "-w", wl, arg, target, "-q", pcap]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True,
                                     timeout=self.cfg["timeout"])
            except subprocess.TimeoutExpired:
                log(f"timeout on {os.path.basename(wl)} for {target}", "debug")
                continue
            except Exception as e:
                log(f"aircrack error: {e}", "error")
                continue
            m = KEY_FOUND_RE.search(res.stdout or "")
            if m:
                return m.group(1)
        return None

    # ------------------------------------------------------------------ #
    # pcap helpers (scapy)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _find_ssids_bssids(filename):
        ssids, bssids = [], []
        try:
            for pkt in rdpcap(filename):
                if pkt.haslayer(Dot11):
                    if pkt.type == 0 and pkt.subtype == 8:
                        try:
                            ssid = pkt[Dot11Elt].info.decode(errors="ignore")
                        except Exception:
                            ssid = ""
                        bssid = (pkt.addr2 or "").lower()
                        if ssid and ssid not in ssids:
                            ssids.append(ssid)
                        if bssid and bssid not in bssids:
                            bssids.append(bssid)
        except Exception as e:
            log(f"scapy parse error on {filename}: {e}", "error")
        return ssids, bssids

    @staticmethod
    def _has_eapol(filename):
        try:
            for pkt in rdpcap(filename):
                if pkt.haslayer("EAPOL"):
                    return True
        except Exception as e:
            log(f"EAPOL check error on {filename}: {e}", "error")
        return False

    @staticmethod
    def _read_gps(pcap):
        """Read coordinates from the gps plugin's sidecar file, if present.
        Supports .gps.json (evilsocket/jayofelony) and .geo.json variants."""
        base = pcap
        for ext in (".pcap", ".pcapng"):
            if base.endswith(ext):
                base = base[: -len(ext)]
                break
        for sidecar_ext in (".gps.json", ".geo.json"):
            p = base + sidecar_ext
            if os.path.isfile(p):
                try:
                    data = json.load(open(p))
                    # location plugins nest coords differently; try common keys
                    loc = data.get("location", data)
                    lat = (loc.get("Latitude") if isinstance(loc, dict) else None)
                    lon = (loc.get("Longitude") if isinstance(loc, dict) else None)
                    if lat is None:
                        lat = data.get("lat")
                    if lon is None:
                        lon = data.get("lon")
                    if lat not in (None, 0) and lon not in (None, 0):
                        return float(lat), float(lon)
                except Exception as e:
                    log(f"gps sidecar parse error {p}: {e}", "debug")
        return None, None

    # ------------------------------------------------------------------ #
    # state / persistence
    # ------------------------------------------------------------------ #
    def _record(self, bssid, essid, pcap, status, password, lat=None, lon=None):
        try:
            self._db.execute(
                """INSERT INTO results
                       (bssid, essid, pcap, status, password, lat, lon, updated_at)
                   VALUES (?,?,?,?,?,?,?,?)
                   ON CONFLICT(bssid) DO UPDATE SET
                       essid=excluded.essid, pcap=excluded.pcap,
                       status=excluded.status, password=excluded.password,
                       lat=excluded.lat, lon=excluded.lon,
                       updated_at=excluded.updated_at""",
                (bssid, essid, pcap, status, password, lat, lon, int(time.time())),
            )
            self._db.commit()
        except Exception as e:
            log(f"db write error: {e}", "error")

        if status == "cracked" and password is not None:
            try:
                with open(self.cfg["potfile"], "a") as f:
                    f.write(f"{bssid}\t{essid}\t{password}\n")
            except Exception as e:
                log(f"potfile write error: {e}", "error")

        self._refresh_counts()

    def _on_crack(self, ssid, password):
        log(f"CRACKED {ssid} -> {password}", "warning")
        with self._lock:
            self._cracked.append((ssid, password))
            if self.cfg["celebrate"]:
                self._flash_ssid = ssid or "?"
                self._flash_until = time.time() + 8

    def _refresh_counts(self):
        try:
            row = self._db.execute(
                "SELECT COUNT(*), SUM(status='cracked') FROM results"
            ).fetchone()
        except Exception:
            return
        with self._lock:
            self._total = row[0] or 0
            self._cracked_count = row[1] or 0

    def _load_state(self):
        try:
            rows = self._db.execute(
                "SELECT essid, bssid, password FROM results WHERE status='cracked'"
            ).fetchall()
        except Exception:
            rows = []
        with self._lock:
            self._cracked = [((e or b), p) for (e, b, p) in rows if p]
            self._cycle_idx = 0
            self._last_cycle = time.time()
        self._refresh_counts()

    def _enqueue_existing(self):
        d = self.cfg["handshakes_dir"]
        if not os.path.isdir(d):
            log(f"handshakes dir not found for rescan: {d}", "debug")
            return
        n = 0
        for name in sorted(os.listdir(d)):
            if name.endswith(".pcap") or name.endswith(".pcapng"):
                self._q.put((os.path.join(d, name), None, ""))
                n += 1
        log(f"startup rescan queued {n} pcap(s)")

    # ------------------------------------------------------------------ #
    # misc
    # ------------------------------------------------------------------ #
    def _wordlists(self):
        out = []
        wl = self.cfg.get("wordlist")
        if wl and os.path.isfile(wl):
            out.append(wl)
        folder = self.cfg.get("wordlist_folder")
        if folder and os.path.isdir(folder):
            for name in sorted(os.listdir(folder)):
                p = os.path.join(folder, name)
                if os.path.isfile(p) and name.lower().endswith(".txt"):
                    out.append(p)
        seen, uniq = set(), []
        for p in out:
            if p not in seen:
                seen.add(p)
                uniq.append(p)
        return uniq

    @staticmethod
    def _safe_remove(path):
        try:
            os.remove(path)
            log(f"deleted {path}", "debug")
        except Exception as e:
            log(f"could not delete {path}: {e}", "debug")
