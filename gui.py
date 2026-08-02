#!/usr/bin/env python3
"""pwn_crack GUI — pick which captured WiFi handshake(s) to crack with
hashcat (GPU), choose the attack type (wordlist / mask / hybrid / raw
custom args), watch live progress, and keep a history of cracked
networks. No external deps beyond tkinter + hashcat/hcxtools installed."""

import os
import re
import sys
import glob
import json
import shlex
import shutil
import subprocess
import threading
import queue
import datetime
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

BASE = os.path.dirname(os.path.abspath(__file__))
HISTORY_PATH = os.path.join(BASE, "crack_history.json")
CRACKED_TXT = os.path.join(BASE, "cracked_passwords.txt")
POTFILE = os.path.join(BASE, "hashcat.potfile")
DEFAULT_WORDLIST = os.path.join(BASE, "top100k.txt")
ROCKYOU = os.path.join(BASE, "rockyou.txt")
RULES_DIR = "/usr/share/hashcat/rules"

PROGRESS_RE = re.compile(r"PROGRESS\t(\d+)\t(\d+)")
RECHASH_RE = re.compile(r"RECHASH\t(\d+)\t(\d+)")

CHARSETS = {
    "lower": "abcdefghijklmnopqrstuvwxyz",
    "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "digit": "0123456789",
    "special": "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ ",
}

ATTACK_MODES = [
    ("wordlist", "Wordlist (+ optional rule)"),
    ("mask", "Mask / brute-force (choose charset)"),
    ("hybrid_wm", "Hybrid: wordlist + mask (suffix)"),
    ("hybrid_mw", "Hybrid: mask + wordlist (prefix)"),
    ("custom", "Custom (raw hashcat arguments)"),
]


def find_sd_card():
    for pattern in ("/media/*/*/etc/pwnagotchi/config.toml",
                     "/run/media/*/*/etc/pwnagotchi/config.toml"):
        for cfg in glob.glob(pattern):
            return os.path.dirname(os.path.dirname(os.path.dirname(cfg)))
    return None


def find_handshakes_dir():
    card = find_sd_card()
    if card:
        d = os.path.join(card, "home", "pi", "handshakes")
        if os.path.isdir(d):
            return d
    pulled = sorted(glob.glob(os.path.join(BASE, "pulled_*")), reverse=True)
    for p in pulled:
        if os.path.isdir(p):
            return p
    return None


def parse_pcap_name(fname):
    base = os.path.splitext(os.path.basename(fname))[0]
    if "_" in base:
        ssid, bssid = base.rsplit("_", 1)
        if len(bssid) == 12 and all(c in "0123456789abcdefABCDEF" for c in bssid):
            return ssid, bssid.lower()
    return base, ""


def load_history():
    if os.path.exists(HISTORY_PATH):
        try:
            with open(HISTORY_PATH) as f:
                return json.load(f)
        except Exception:
            return []
    return []


def save_history(hist):
    with open(HISTORY_PATH, "w") as f:
        json.dump(hist, f, indent=2)


def append_cracked_txt(entry):
    """Human-readable, append-only record of every cracked password (never
    overwritten, so it survives even if crack_history.json is ever reset)."""
    is_new_file = not os.path.exists(CRACKED_TXT)
    with open(CRACKED_TXT, "a") as f:
        if is_new_file:
            f.write("# time                 ssid                              bssid          password\n")
        f.write(f"{entry['time']}   {entry['ssid']:<32}  {entry['bssid']}  {entry['password']}\n")


def cleanup_old_runs():
    """gui_run_* working dirs only hold intermediate hash files — once a
    session's results are saved to history/txt, the dir is disposable."""
    for d in glob.glob(os.path.join(BASE, "gui_run_*")):
        if os.path.isdir(d):
            shutil.rmtree(d, ignore_errors=True)


def count_lines(path):
    try:
        with open(path, "rb") as f:
            return sum(1 for _ in f)
    except Exception:
        return 0


def list_rule_files():
    if not os.path.isdir(RULES_DIR):
        return []
    return sorted(f for f in os.listdir(RULES_DIR) if f.endswith(".rule"))


class App:
    def __init__(self, root):
        self.root = root
        root.title("pwn_crack — hashcat GUI")
        root.geometry("1060x920")
        root.minsize(900, 700)

        cleanup_old_runs()

        self.handshakes_dir = find_handshakes_dir()
        self.check_vars = {}
        self.history = load_history()
        self.proc = None
        self.log_queue = queue.Queue()

        self._build_ui()
        self._refresh_networks()
        self._refresh_history_view()
        self.root.after(150, self._poll_log)

    # ---------------------------------------------------------------- UI
    def _build_ui(self):
        top = ttk.Frame(self.root, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="Handshakes dir:").pack(side="left")
        self.dir_label = ttk.Label(top, text=self.handshakes_dir or "(not found)",
                                    foreground="blue")
        self.dir_label.pack(side="left", padx=6)
        ttk.Button(top, text="Refresh", command=self._refresh_networks).pack(side="left", padx=4)
        ttk.Button(top, text="Browse dir...", command=self._browse_dir).pack(side="left")

        main = ttk.Panedwindow(self.root, orient="horizontal")
        main.pack(fill="both", expand=True, padx=8, pady=4)

        left = ttk.Frame(main)
        main.add(left, weight=1)

        ttk.Label(left, text="Select network(s) to crack:", font=("", 10, "bold")).pack(anchor="w")
        net_frame = ttk.Frame(left)
        net_frame.pack(fill="both", expand=False)
        self.net_canvas = tk.Canvas(net_frame, borderwidth=0, highlightthickness=0, height=170)
        net_scroll = ttk.Scrollbar(net_frame, orient="vertical", command=self.net_canvas.yview)
        self.net_inner = ttk.Frame(self.net_canvas)
        self.net_inner.bind("<Configure>",
                             lambda e: self.net_canvas.configure(scrollregion=self.net_canvas.bbox("all")))
        self.net_canvas.create_window((0, 0), window=self.net_inner, anchor="nw")
        self.net_canvas.configure(yscrollcommand=net_scroll.set)
        self.net_canvas.pack(side="left", fill="both", expand=True)
        net_scroll.pack(side="right", fill="y")

        def _on_mousewheel(event):
            if event.num == 5 or event.delta < 0:
                self.net_canvas.yview_scroll(1, "units")
            elif event.num == 4 or event.delta > 0:
                self.net_canvas.yview_scroll(-1, "units")

        def _bind_wheel(_e):
            self.net_canvas.bind_all("<MouseWheel>", _on_mousewheel)
            self.net_canvas.bind_all("<Button-4>", _on_mousewheel)
            self.net_canvas.bind_all("<Button-5>", _on_mousewheel)

        def _unbind_wheel(_e):
            self.net_canvas.unbind_all("<MouseWheel>")
            self.net_canvas.unbind_all("<Button-4>")
            self.net_canvas.unbind_all("<Button-5>")

        self.net_canvas.bind("<Enter>", _bind_wheel)
        self.net_canvas.bind("<Leave>", _unbind_wheel)

        btns = ttk.Frame(left)
        btns.pack(fill="x", pady=4)
        ttk.Button(btns, text="Select all", command=self._select_all).pack(side="left")
        ttk.Button(btns, text="Select none", command=self._select_none).pack(side="left", padx=4)

        # ---- attack mode ----
        atk = ttk.LabelFrame(left, text="Attack", padding=6)
        atk.pack(fill="x", pady=8)

        mode_row = ttk.Frame(atk)
        mode_row.pack(fill="x")
        ttk.Label(mode_row, text="Type:").pack(side="left")
        self.mode_var = tk.StringVar(value="wordlist")
        self.mode_combo = ttk.Combobox(
            mode_row, state="readonly", width=32,
            values=[label for _, label in ATTACK_MODES])
        self.mode_combo.current(0)
        self.mode_combo.pack(side="left", padx=4)
        self.mode_combo.bind("<<ComboboxSelected>>", self._on_mode_change)

        # -- wordlist sub-section --
        wl_frame = ttk.LabelFrame(atk, text="Wordlist (used by: wordlist / hybrid modes)", padding=6)
        wl_frame.pack(fill="x", pady=(8, 0))
        self.wordlist_var = tk.StringVar(
            value=DEFAULT_WORDLIST if os.path.exists(DEFAULT_WORDLIST) else "CUSTOM")
        ttk.Radiobutton(
            wl_frame, text=f"top100k.txt ({count_lines(DEFAULT_WORDLIST)} words)",
            variable=self.wordlist_var, value=DEFAULT_WORDLIST
        ).pack(anchor="w")
        ttk.Radiobutton(
            wl_frame, text=f"rockyou.txt ({count_lines(ROCKYOU)} words)",
            variable=self.wordlist_var, value=ROCKYOU
        ).pack(anchor="w")
        custom_row = ttk.Frame(wl_frame)
        custom_row.pack(fill="x", anchor="w")
        ttk.Radiobutton(custom_row, text="Custom:", variable=self.wordlist_var, value="CUSTOM").pack(side="left")
        self.custom_path = tk.StringVar()
        ttk.Entry(custom_row, textvariable=self.custom_path, width=26).pack(side="left", padx=4)
        ttk.Button(custom_row, text="...", width=3, command=self._browse_wordlist).pack(side="left")

        rule_row = ttk.Frame(wl_frame)
        rule_row.pack(fill="x", pady=(4, 0))
        ttk.Label(rule_row, text="Rule (wordlist mode only):").pack(side="left")
        self.rule_var = tk.StringVar(value="best64.rule")
        rule_values = ["(none)"] + list_rule_files()
        self.rule_combo = ttk.Combobox(rule_row, state="readonly", width=28,
                                        values=rule_values, textvariable=self.rule_var)
        if "best64.rule" in rule_values:
            self.rule_var.set("best64.rule")
        else:
            self.rule_var.set("(none)")
        self.rule_combo.pack(side="left", padx=4)

        # -- mask / brute-force sub-section --
        mask_frame = ttk.LabelFrame(
            atk, text="Mask / brute-force charset (used by: mask / hybrid modes)", padding=6)
        mask_frame.pack(fill="x", pady=(8, 0))

        cs_row = ttk.Frame(mask_frame)
        cs_row.pack(fill="x")
        self.cs_lower = tk.BooleanVar(value=True)
        self.cs_upper = tk.BooleanVar(value=False)
        self.cs_digit = tk.BooleanVar(value=False)
        self.cs_special = tk.BooleanVar(value=False)
        ttk.Checkbutton(cs_row, text="lowercase a-z", variable=self.cs_lower).pack(side="left")
        ttk.Checkbutton(cs_row, text="UPPERCASE A-Z", variable=self.cs_upper).pack(side="left")
        ttk.Checkbutton(cs_row, text="digits 0-9", variable=self.cs_digit).pack(side="left")
        ttk.Checkbutton(cs_row, text="special !@#...", variable=self.cs_special).pack(side="left")

        len_row = ttk.Frame(mask_frame)
        len_row.pack(fill="x", pady=(4, 0))
        ttk.Label(len_row, text="length min:").pack(side="left")
        self.len_min = tk.IntVar(value=8)
        ttk.Spinbox(len_row, from_=1, to=63, textvariable=self.len_min, width=4).pack(side="left", padx=(2, 8))
        ttk.Label(len_row, text="max:").pack(side="left")
        self.len_max = tk.IntVar(value=8)
        ttk.Spinbox(len_row, from_=1, to=63, textvariable=self.len_max, width=4).pack(side="left", padx=2)
        ttk.Button(len_row, text="Build mask →", command=self._build_mask).pack(side="left", padx=8)

        mask_edit_row = ttk.Frame(mask_frame)
        mask_edit_row.pack(fill="x", pady=(6, 0))
        ttk.Label(mask_edit_row, text="Mask:").pack(side="left")
        self.mask_var = tk.StringVar()
        ttk.Entry(mask_edit_row, textvariable=self.mask_var, width=34).pack(side="left", padx=4)
        ttk.Label(mask_frame, text="(you can also type a raw hashcat mask directly, e.g. ?u?l?l?l?l?d?d?d)",
                  foreground="gray").pack(anchor="w")

        # -- custom raw args --
        custom_frame = ttk.LabelFrame(atk, text="Raw hashcat args (used by: Custom mode only)", padding=6)
        custom_frame.pack(fill="x", pady=(8, 0))
        self.raw_args_var = tk.StringVar()
        ttk.Entry(custom_frame, textvariable=self.raw_args_var, width=48).pack(fill="x")
        ttk.Label(
            custom_frame,
            text="Appended after: hashcat -m 22000 --potfile-path ... -O <hashfile>\n"
                 "e.g.:  -a 1 top100k.txt top100k.txt   (combinator attack)",
            foreground="gray", justify="left"
        ).pack(anchor="w")

        crack_row = ttk.Frame(left)
        crack_row.pack(fill="x", pady=8)
        self.crack_btn = ttk.Button(crack_row, text="⚡ Crack selected", command=self._start_crack)
        self.crack_btn.pack(side="left")
        self.stop_btn = ttk.Button(crack_row, text="Stop", command=self._stop_crack, state="disabled")
        self.stop_btn.pack(side="left", padx=4)
        self.status_var = tk.StringVar(value="idle")
        ttk.Label(left, textvariable=self.status_var, foreground="green").pack(anchor="w")

        self.progress_var = tk.DoubleVar(value=0)
        self.progress_bar = ttk.Progressbar(left, orient="horizontal", mode="determinate",
                                             variable=self.progress_var, maximum=100)
        self.progress_bar.pack(fill="x", pady=(4, 0))
        self.progress_label_var = tk.StringVar(value="")
        ttk.Label(left, textvariable=self.progress_label_var, foreground="gray").pack(anchor="w")

        ttk.Label(left, text=f"All cracked passwords also saved to: {os.path.basename(CRACKED_TXT)}",
                  foreground="gray").pack(anchor="w", pady=(6, 0))

        right = ttk.Panedwindow(main, orient="vertical")
        main.add(right, weight=2)

        log_frame = ttk.LabelFrame(right, text="hashcat output", padding=4)
        right.add(log_frame, weight=2)
        self.log_text = tk.Text(log_frame, height=16, bg="black", fg="#0f0", font=("monospace", 9))
        self.log_text.pack(fill="both", expand=True)

        hist_frame = ttk.LabelFrame(right, text="Crack history", padding=4)
        right.add(hist_frame, weight=1)
        cols = ("time", "ssid", "bssid", "password", "attack")
        self.hist_tree = ttk.Treeview(hist_frame, columns=cols, show="headings", height=8)
        for c, w in zip(cols, (140, 170, 110, 150, 160)):
            self.hist_tree.heading(c, text=c)
            self.hist_tree.column(c, width=w)
        self.hist_tree.pack(fill="both", expand=True)

    def _on_mode_change(self, _evt=None):
        idx = self.mode_combo.current()
        self.mode_var.set(ATTACK_MODES[idx][0])

    def _build_mask(self):
        charset = ""
        if self.cs_lower.get():
            charset += CHARSETS["lower"]
        if self.cs_upper.get():
            charset += CHARSETS["upper"]
        if self.cs_digit.get():
            charset += CHARSETS["digit"]
        if self.cs_special.get():
            charset += CHARSETS["special"]
        if not charset:
            messagebox.showwarning("No charset", "Tick at least one charset checkbox first.")
            return
        maxlen = max(1, self.len_max.get())
        self.mask_var.set("?1" * maxlen)
        self._log(f"[*] Built mask for charset [{len(charset)} chars] length "
                  f"{self.len_min.get()}-{maxlen}: {self.mask_var.get()}")

    # ------------------------------------------------------------ actions
    def _browse_dir(self):
        d = filedialog.askdirectory(initialdir=self.handshakes_dir or BASE)
        if d:
            self.handshakes_dir = d
            self.dir_label.config(text=d)
            self._refresh_networks()

    def _browse_wordlist(self):
        p = filedialog.askopenfilename(initialdir=BASE)
        if p:
            self.custom_path.set(p)
            self.wordlist_var.set("CUSTOM")

    def _refresh_networks(self):
        for w in self.net_inner.winfo_children():
            w.destroy()
        self.check_vars = {}
        if not self.handshakes_dir or not os.path.isdir(self.handshakes_dir):
            ttk.Label(self.net_inner, text="(no handshakes dir — insert/mount SD card or Browse)").pack(anchor="w")
            return
        files = sorted(glob.glob(os.path.join(self.handshakes_dir, "*.pcap")) +
                        glob.glob(os.path.join(self.handshakes_dir, "*.pcapng")))
        cracked_bssids = {h["bssid"] for h in self.history if h.get("password")}
        if not files:
            ttk.Label(self.net_inner, text="(no pcap files found here)").pack(anchor="w")
        for fp in files:
            ssid, bssid = parse_pcap_name(fp)
            var = tk.BooleanVar(value=False)
            label = f"{ssid}  ({bssid})"
            if bssid in cracked_bssids:
                label += "   ✓ already cracked"
            ttk.Checkbutton(self.net_inner, text=label, variable=var).pack(anchor="w")
            self.check_vars[fp] = var

    def _select_all(self):
        for v in self.check_vars.values():
            v.set(True)

    def _select_none(self):
        for v in self.check_vars.values():
            v.set(False)

    def _refresh_history_view(self):
        for i in self.hist_tree.get_children():
            self.hist_tree.delete(i)
        for h in sorted(self.history, key=lambda x: x.get("time", ""), reverse=True):
            self.hist_tree.insert("", "end", values=(
                h.get("time", ""), h.get("ssid", ""), h.get("bssid", ""),
                h.get("password", ""), h.get("attack", h.get("wordlist", ""))))

    def _log(self, line):
        self.log_queue.put(("log", line))

    def _progress(self, pct, text):
        self.log_queue.put(("progress", (pct, text)))

    def _poll_log(self):
        try:
            while True:
                kind, payload = self.log_queue.get_nowait()
                if kind == "log":
                    self.log_text.insert("end", payload + "\n")
                    self.log_text.see("end")
                elif kind == "progress":
                    pct, text = payload
                    self.progress_var.set(pct)
                    self.progress_label_var.set(f"{pct:.1f}%" + (f"  —  {text}" if text else ""))
        except queue.Empty:
            pass
        self.root.after(150, self._poll_log)

    def _resolved_wordlist(self):
        wl = self.wordlist_var.get()
        if wl == "CUSTOM":
            wl = self.custom_path.get()
        return wl

    def _build_command(self, hashfile):
        """Returns (cmd_list, attack_label) or raises ValueError with a user message."""
        mode = self.mode_var.get()
        base = ["hashcat", "-m", "22000", "--potfile-path", POTFILE, "-O", hashfile,
                "--status", "--status-timer", "2", "--machine-readable"]

        if mode == "wordlist":
            wl = self._resolved_wordlist()
            if not wl or not os.path.exists(wl):
                raise ValueError("Pick a valid wordlist first.")
            cmd = base + ["-a", "0", wl]
            rule = self.rule_var.get()
            if rule and rule != "(none)":
                cmd += ["-r", os.path.join(RULES_DIR, rule)]
            label = f"wordlist:{os.path.basename(wl)}" + (f"+{rule}" if rule != "(none)" else "")
            return cmd, label

        if mode in ("mask", "hybrid_wm", "hybrid_mw"):
            mask = self.mask_var.get().strip()
            if not mask:
                raise ValueError("Build or type a mask first.")
            charset = ""
            if self.cs_lower.get():
                charset += CHARSETS["lower"]
            if self.cs_upper.get():
                charset += CHARSETS["upper"]
            if self.cs_digit.get():
                charset += CHARSETS["digit"]
            if self.cs_special.get():
                charset += CHARSETS["special"]
            extra = []
            if charset:
                extra += ["-1", charset]
            minlen, maxlen = self.len_min.get(), self.len_max.get()
            if minlen != maxlen:
                extra += ["--increment", "--increment-min", str(minlen), "--increment-max", str(maxlen)]

            if mode == "mask":
                cmd = base + extra + ["-a", "3", mask]
                label = f"mask:{mask}"
            else:
                wl = self._resolved_wordlist()
                if not wl or not os.path.exists(wl):
                    raise ValueError("Pick a valid wordlist first (needed for hybrid mode).")
                if mode == "hybrid_wm":
                    cmd = base + extra + ["-a", "6", wl, mask]
                    label = f"hybrid wl+mask:{mask}"
                else:
                    cmd = base + extra + ["-a", "7", mask, wl]
                    label = f"hybrid mask+wl:{mask}"
            return cmd, label

        if mode == "custom":
            raw = self.raw_args_var.get().strip()
            if not raw:
                raise ValueError("Type raw hashcat arguments for Custom mode.")
            cmd = base + shlex.split(raw)
            return cmd, f"custom:{raw}"

        raise ValueError(f"Unknown attack mode: {mode}")

    def _start_crack(self):
        selected = [fp for fp, v in self.check_vars.items() if v.get()]
        if not selected:
            messagebox.showwarning("No selection", "Select at least one network first.")
            return
        try:
            # validate early (uses a dummy hashfile path just for validation)
            self._build_command("/tmp/__dummy__.22000")
        except ValueError as e:
            messagebox.showwarning("Attack config", str(e))
            return
        self.crack_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status_var.set("running...")
        self.progress_var.set(0)
        self.progress_label_var.set("")
        self.log_text.delete("1.0", "end")
        t = threading.Thread(target=self._crack_worker, args=(selected,), daemon=True)
        t.start()

    def _stop_crack(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self._log("[stopped by user]")

    def _crack_worker(self, selected):
        workdir = os.path.join(BASE, "gui_run_" + datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
        os.makedirs(workdir, exist_ok=True)
        hashfile = os.path.join(workdir, "target.22000")

        self._log(f"[*] Converting {len(selected)} pcap(s)...")
        r = subprocess.run(["hcxpcapngtool", "-o", hashfile] + selected, capture_output=True, text=True)
        tail = (r.stdout or "")[-1200:]
        if tail:
            self._log(tail)
        if r.stderr:
            self._log(r.stderr[-400:])

        if not os.path.exists(hashfile) or os.path.getsize(hashfile) == 0:
            self._log("[!] No crackable hashes extracted from selection.")
            shutil.rmtree(workdir, ignore_errors=True)
            self.root.after(0, self._finish)
            return

        try:
            cmd, attack_label = self._build_command(hashfile)
        except ValueError as e:
            self._log(f"[!] {e}")
            shutil.rmtree(workdir, ignore_errors=True)
            self.root.after(0, self._finish)
            return

        self._log("[*] Running: " + " ".join(cmd))
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      text=True, bufsize=1)
        for line in self.proc.stdout:
            line = line.rstrip()
            if line.startswith("STATUS\t"):
                pm = PROGRESS_RE.search(line)
                rm = RECHASH_RE.search(line)
                if pm:
                    done, total = int(pm.group(1)), int(pm.group(2))
                    pct = (done / total * 100) if total else 0.0
                    rec_txt = f"{rm.group(1)}/{rm.group(2)} recovered" if rm else ""
                    self._progress(pct, rec_txt)
            else:
                self._log(line)
        self.proc.wait()
        self._progress(100.0, "done")

        self._log("[*] Checking results...")
        show = subprocess.run(["hashcat", "-m", "22000", "--potfile-path", POTFILE,
                                "--show", hashfile], capture_output=True, text=True)
        new_cracks = 0
        for line in show.stdout.splitlines():
            # hashcat --show for -m 22000: hash:apmac:stamac:essid:password
            fields = line.split(":")
            if len(fields) < 5:
                continue
            bssid = fields[1]
            ssid = fields[3]
            password = ":".join(fields[4:])
            entry = {
                "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "ssid": ssid,
                "bssid": bssid,
                "password": password,
                "attack": attack_label,
            }
            if not any(h.get("bssid") == bssid and h.get("password") == password for h in self.history):
                self.history.append(entry)
                append_cracked_txt(entry)
                new_cracks += 1
            self._log(f"    CRACKED {ssid} ({bssid}) -> {password}")

        if new_cracks:
            save_history(self.history)
            self._log(f"[*] {new_cracks} new password(s) appended to {os.path.basename(CRACKED_TXT)}")
        else:
            self._log("[*] Nothing new cracked.")

        shutil.rmtree(workdir, ignore_errors=True)
        self.root.after(0, self._finish)

    def _finish(self):
        self.proc = None
        self.status_var.set("idle")
        self.crack_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self._refresh_history_view()
        self._refresh_networks()


def main():
    for tool in ("hashcat", "hcxpcapngtool"):
        if subprocess.run(["which", tool], capture_output=True).returncode != 0:
            print(f"ERROR: {tool} not found in PATH (sudo apt install hashcat hcxtools)")
            sys.exit(1)
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
