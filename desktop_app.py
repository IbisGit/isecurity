"""Deluxe Guard's native desktop window."""
from datetime import datetime
from pathlib import Path
import os
from queue import Empty, Queue
import socket
import shutil
from statistics import median
import subprocess
import sys
from threading import Event, Thread
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

import scanner
from desktop import cleanup, updater
from desktop.core import (
    CHECKLIST, EMAIL, DownloadMonitor, Storage, data_folder, digest_matches, file_stamp,
    quarantine, regular, scan_file,
)
from desktop.protection import claim_instance, game_priority, scan_roots, set_startup, vpn_control, vpn_profiles, vpn_state, walk_files, watch_device
from setup_scanner import build_database

BG, NAV, CARD, EDGE = "#0b1118", "#101923", "#141f2a", "#243545"
FG, MUTED, GREEN, RED = "#eef5fa", "#9aabbb", "#54e5a5", "#ffadb5"
PAGES = ("Overview", "24/7 Security", "Malware Scanner", "Quarantine", "Ping Booster", "Secure VPN", "Storage Cleanup", "Updates", "Deluxe Main")
SCAN_INTERVALS = {"Off": 0, "Daily": 86400, "Weekly": 604800}
FONT = "Segoe UI" if os.name == "nt" else "DejaVu Sans"


class DeluxeGuard:
    def __init__(self, window, directory, show_request=None):
        self.window = window
        self.store = Storage(directory)
        scanner.DATABASE = directory / "malware.yarc"
        self.results = Queue()
        self.full_events = Queue()
        self.full_cancel = None
        self.full_summary = tk.StringVar(value="Check files across local disks.")
        self.show_request = show_request
        self.show_stamp = show_request.stat().st_mtime_ns if show_request and show_request.exists() else 0
        self.busy = False
        self.engine = scanner.ready()
        self.monitor = None
        self.monitor_job = None
        self.monitor_results = Queue()
        self.device_results = Queue()
        self.device_stop = None
        self.device_thread = None
        self.device_retry = 0
        self.device_status = tk.StringVar(value="24/7 Security is off.")
        self.account = None
        self.create_account = False
        self.last_ping = []
        self.ping_targets = ("1.1.1.1", "", "443")
        self.vpn_result = tk.StringVar(value="Use Check status to read the current connection.")
        self.cleanup_result = None
        self.update_result = None
        self.update_status = tk.StringVar(value="Automatic checks run while Deluxe Guard is open.")
        self.cleanup_summary = tk.StringVar(value="Preview the space you can reclaim.")
        self.saved_vpns = None
        self.page = "Overview"
        self.message = tk.StringVar(value="Ready")
        window.title("Deluxe Guard")
        window.geometry("1120x730")
        window.minsize(850, 610)
        window.configure(bg=BG)
        self.styles()

        self.nav = tk.Frame(window, bg=NAV, width=225)
        self.nav.pack(side="left", fill="y")
        self.nav.pack_propagate(False)
        self.text(self.nav, "◆  Deluxe Guard", 18, GREEN, NAV, bold=True).pack(anchor="w", padx=18, pady=(25, 4))
        self.text(self.nav, "DESKTOP SECURITY", 9, MUTED, NAV, bold=True).pack(anchor="w", padx=21, pady=(0, 28))
        self.navigation = {}
        for page in PAGES:
            entry = self.button(self.nav, page, lambda name=page: self.navigate(name), width=18)
            entry.pack(fill="x", padx=13, pady=3)
            self.navigation[page] = entry
        self.text(self.nav, "Local file scanning", 9, MUTED, NAV).pack(side="bottom", anchor="w", padx=21, pady=20)

        workspace = tk.Frame(window, bg=BG)
        workspace.pack(side="left", fill="both", expand=True)
        footer = tk.Frame(workspace, bg=NAV)
        footer.pack(side="bottom", fill="x")
        tk.Label(footer, textvariable=self.message, font=(FONT, 9), fg=MUTED, bg=NAV, anchor="w").pack(fill="x", padx=21, pady=9)
        self.content = tk.Frame(workspace, bg=BG)
        self.content.pack(fill="both", expand=True, padx=25, pady=23)
        if self.store.data["monitor"] and self.store.data["folder"]:
            folder = Path(self.store.data["folder"])
            if folder.is_dir():
                self.monitor = DownloadMonitor(folder)
        self.sync_device_watch()
        self.render()
        self.window.after(120, self.drain_results)
        self.window.after(2600, self.poll_monitor)
        self.window.after(5000, self.tick_schedule)
        self.window.after(8500, self.tick_updates)
        self.window.protocol("WM_DELETE_WINDOW", self.close_window)

    def styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=FG,
                        bordercolor=EDGE, font=(FONT, 10), rowheight=33)
        style.configure("Treeview.Heading", background=NAV, foreground=MUTED, font=(FONT, 9, "bold"))
        style.map("Treeview", background=[("selected", "#204a42")], foreground=[("selected", FG)])

    def text(self, parent, value, size=11, color=FG, background=CARD, bold=False, wrap=620):
        weight = "bold" if bold else "normal"
        return tk.Label(parent, text=value, font=(FONT, size, weight), fg=color, bg=background,
                        wraplength=wrap, justify="left", anchor="w")

    def button(self, parent, title, callback, primary=False, width=0):
        return tk.Button(parent, text=title, command=callback, width=width, bd=0, padx=12, pady=8,
                         bg=GREEN if primary else EDGE, fg=BG if primary else FG,
                         activebackground="#87f5c8" if primary else "#334b5e",
                         activeforeground=BG if primary else FG, cursor="hand2", font=(FONT, 10, "bold"))

    def panel(self, title=None, description=None):
        panel = tk.Frame(self.content, bg=CARD, highlightbackground=EDGE, highlightthickness=1, padx=15, pady=13)
        panel.pack(fill="x", pady=(0, 11))
        if title:
            self.text(panel, title, 13, bold=True).pack(fill="x")
        if description:
            self.text(panel, description, color=MUTED).pack(fill="x", pady=(4, 0))
        return panel

    def controls(self, parent):
        row = tk.Frame(parent, bg=CARD)
        row.pack(fill="x", pady=(10, 0))
        return row

    def action(self, row, caption, callback, primary=False):
        self.button(row, caption, callback, primary).pack(side="left", padx=(0, 8))

    def navigate(self, page):
        self.page = page
        self.render()
        if page in {"24/7 Security", "Secure VPN"} and self.saved_vpns is None:
            self.refresh_vpns()

    def render(self):
        for widget in self.content.winfo_children():
            widget.destroy()
        for page, button in self.navigation.items():
            button.configure(bg="#194136" if page == self.page else NAV, fg=GREEN if page == self.page else MUTED)
        self.text(self.content, self.page, 26, FG, BG, bold=True).pack(fill="x", pady=(0, 15))
        {
            "Overview": self.overview, "24/7 Security": self.protection_view, "Malware Scanner": self.scan_view, "Quarantine": self.quarantine_view,
            "Ping Booster": self.ping_view, "Secure VPN": self.vpn_view, "Storage Cleanup": self.cleanup_view,
            "Updates": self.updates_view, "Deluxe Main": self.account_view,
        }[self.page]()

    def overview(self):
        history = self.store.data["history"]
        pending = [entry for entry in history if entry["status"] in {"threat", "quarantined"}]
        hero = self.panel("Your security command center",
                          "Scan downloads with local malware signatures, review flagged files, and track your account security.")
        self.text(hero, "●  Scanner ready" if self.engine else "●  Scanner setup needed",
                  color=GREEN if self.engine else "#ffd29a", bold=True).pack(anchor="w", pady=(13, 0))
        controls = self.controls(hero)
        self.action(controls, "Whole PC Scan", self.start_full_scan, True)
        self.action(controls, "24/7 Security", lambda: self.navigate("24/7 Security"))
        self.action(controls, "Storage Cleanup", lambda: self.navigate("Storage Cleanup"))
        shortcuts = self.controls(hero)
        self.action(shortcuts, "Update ready" if self.update_result else "Check for updates",
                    self.open_updates_from_overview)
        quick_vpn = self.store.data.get("quick_vpn")
        if quick_vpn:
            self.action(shortcuts, "Quick Connect VPN", lambda: self.change_vpn(quick_vpn, True))
        summary = tk.Label(hero, textvariable=self.full_summary, font=(FONT, 9), fg=MUTED, bg=CARD, anchor="w")
        summary.pack(fill="x", pady=(9, 0))
        if self.full_cancel is not None:
            self.action(controls, "Cancel scan", self.full_cancel.set)
        stats = tk.Frame(self.content, bg=BG)
        stats.pack(fill="x", pady=(2, 14))
        for index, (label, value) in enumerate((
            ("Files scanned", str(self.store.data.get("total", len(history)))),
            ("Awaiting review", str(len(pending))),
            ("24/7 Security", "On" if self.device_thread and self.device_thread.is_alive() and not self.device_stop.is_set() else "Off"),
        )):
            stats.columnconfigure(index, weight=1, uniform="stats")
            tile = tk.Frame(stats, bg=CARD, highlightbackground=EDGE, highlightthickness=1, padx=13, pady=11)
            tile.grid(row=0, column=index, sticky="ew", padx=(0, 6))
            self.text(tile, label, 9, MUTED).pack(fill="x")
            self.text(tile, value, 19, GREEN, bold=True).pack(fill="x")
        self.activity(history[:12], "Recent scans")

    def start_full_scan(self, scheduled=False):
        if self.full_cancel is not None:
            self.message.set("A whole PC scan is already running.")
            return
        if not self.engine:
            self.message.set("Set up the scanner first, then select Whole PC Scan again.")
            self.navigate("Malware Scanner")
            return
        cancel = Event()
        self.full_cancel = cancel
        interval = SCAN_INTERVALS.get(self.store.data.get("scan_frequency"), 0)
        if interval:
            self.store.data["scan_next"] = time.time() + interval
            self.store.save()
        self.full_summary.set("Scanning readable files on local disks…")
        if not scheduled or self.page == "Overview":
            self.render()

        def work():
            scanned = skipped = detections = 0
            next_update = 0.0

            def skip():
                nonlocal skipped
                skipped += 1

            try:
                for path, info in walk_files(scan_roots(), cancel, skip):
                    if info.st_size > scanner.MAX_FILE or info.st_nlink != 1:
                        skipped += 1
                    else:
                        result = self.scan_record(path)
                        if result["status"] in {"error", "partial"}:
                            skipped += 1
                        else:
                            scanned += 1
                        if result["status"] == "threat":
                            detections += 1
                            self.full_events.put(("detection", result))
                    now = time.monotonic()
                    if now >= next_update:
                        self.full_events.put(("progress", (scanned, skipped, detections)))
                        next_update = now + 0.45
            except Exception as error:
                self.full_events.put(("error", str(error)))
            finally:
                self.full_events.put(("done", (scanned, skipped, detections, cancel.is_set())))

        Thread(target=work, daemon=True).start()

    def drain_full_scan(self):
        for _ in range(50):
            try:
                action, payload = self.full_events.get_nowait()
            except Empty:
                return
            if action == "detection":
                self.store.data["history"].insert(0, payload)
                self.store.save()
            elif action == "error":
                self.message.set(payload)
            else:
                scanned, skipped, detections = payload[:3]
                counts = f"{scanned:,} checked · {skipped:,} skipped or incomplete · {detections:,} detections"
                self.full_summary.set(counts)
                if action == "done":
                    self.full_cancel = None
                    self.store.data["total"] = self.store.data.get("total", 0) + scanned
                    self.store.save()
                    self.full_summary.set(("Scan stopped · " if payload[3] else "Scan ended · ") + counts)
                    if self.page in {"Overview", "Quarantine"}:
                        self.render()

    def protection_view(self):
        active = bool(self.store.data.get("always_on"))
        description = "Continuously scans accessible files across local drives and checks new or changed files on later passes. Starts at sign-in."
        panel = self.panel("Whole-device protection", description)
        tk.Label(panel, textvariable=self.device_status, font=(FONT, 10, "bold"), fg=GREEN if active else MUTED,
                 bg=CARD, anchor="w", wraplength=560, justify="left").pack(fill="x", pady=(8, 0))
        row = self.controls(panel)
        self.action(row, "Turn off 24/7 Security" if active else "Turn on 24/7 Security", self.toggle_always_on, True)
        if active and not self.engine:
            self.action(row, "Set up scanner", self.update_rules)
        if active:
            self.action(row, "Quit Deluxe Guard", self.confirm_quit)
        schedule = self.panel("Scheduled scans", "Run a whole PC scan while Deluxe Guard is open. Overdue scans resume when you reopen it.")
        frequency = ttk.Combobox(schedule, values=list(SCAN_INTERVALS), state="readonly", width=12)
        frequency.set(self.store.data.get("scan_frequency", "Off"))
        frequency.pack(anchor="w", pady=(8, 0))
        frequency.bind("<<ComboboxSelected>>", lambda _event: self.save_schedule(frequency.get()))
        due = self.store.data.get("scan_next", 0)
        if due:
            when = datetime.fromtimestamp(due).strftime("%b %d at %H:%M")
            self.text(schedule, f"Next scan: {when}", 9, MUTED).pack(anchor="w", pady=(5, 0))
        row = self.controls(schedule)
        quick = self.store.data.get("quick_vpn")
        if quick:
            self.action(row, "VPN on", lambda: self.change_vpn(quick, True))
            self.action(row, "VPN off", lambda: self.change_vpn(quick, False))
        self.action(row, "VPN controls", lambda: self.navigate("Secure VPN"))

    def save_schedule(self, frequency):
        interval = SCAN_INTERVALS[frequency]
        self.store.data["scan_frequency"] = frequency
        self.store.data["scan_next"] = time.time() + interval if interval else 0
        self.store.save()
        self.message.set("Scan schedule updated.")
        self.render()

    def tick_schedule(self):
        due = self.store.data.get("scan_next", 0)
        if self.engine and due and due <= time.time() and self.full_cancel is None and not self.busy:
            self.start_full_scan(scheduled=True)
        self.window.after(30_000, self.tick_schedule)

    def toggle_always_on(self):
        enabled = not self.store.data.get("always_on")
        try:
            set_startup(enabled)
            self.store.data["always_on"] = enabled
            self.store.save()
        except (OSError, ValueError) as error:
            self.message.set(str(error))
            return
        self.device_retry = 0
        self.sync_device_watch()
        self.message.set("24/7 Security enabled." if enabled else "24/7 Security is off.")
        self.render()
        if enabled and not self.engine and not self.busy:
            self.update_rules()

    def sync_device_watch(self):
        if not self.store.data.get("always_on"):
            if self.device_stop:
                self.device_stop.set()
            self.device_status.set("24/7 Security is off.")
            return
        if not self.engine:
            self.device_status.set("Set up the scanner to begin whole-device protection.")
            return
        if self.device_thread and self.device_thread.is_alive():
            return
        if time.monotonic() < self.device_retry:
            return
        stop = Event()
        self.device_stop = stop
        self.device_status.set("Starting a scan across accessible local drives…")

        def report(kind, value):
            self.device_results.put((stop, kind, value))

        def work():
            try:
                watch_device(self.store.directory.resolve(), stop, self.scan_record, report)
            except Exception as error:
                report("error", str(error))

        self.device_thread = Thread(target=work, daemon=True)
        self.device_thread.start()

    def drain_device_watch(self):
        detections = []
        for _ in range(40):
            try:
                stop, kind, value = self.device_results.get_nowait()
            except Empty:
                break
            if stop is not self.device_stop or stop.is_set():
                continue
            if kind == "status":
                self.device_status.set(value)
            elif kind == "error":
                self.device_retry = time.monotonic() + 60
                self.device_status.set(f"Protection paused. Retrying in one minute. {value}")
            else:
                detections.append(value)
        if detections:
            known = {(entry["path"], entry.get("digest")) for entry in self.store.data["history"]
                     if entry["status"] == "threat"}
            new = [entry for entry in detections if (entry["path"], entry.get("digest")) not in known]
            if new:
                self.record_scans(new)


    def close_window(self):
        if self.store.data.get("always_on"):
            self.window.iconify()
            return
        self.window.destroy()

    def confirm_quit(self):
        if messagebox.askyesno("Pause protection?", "Background protection pauses until Deluxe Guard opens again.", parent=self.window):
            self.window.destroy()

    def refresh_vpns(self):
        def done(profiles):
            self.saved_vpns = profiles
            self.message.set(f"{len(profiles)} saved VPN profiles found.")
            if self.page in {"24/7 Security", "Secure VPN"}:
                self.render()
        self.start_job(vpn_profiles, done, "Looking for saved VPN profiles…")

    def change_vpn(self, name, enabled):
        name = name.strip()
        def done(state):
            self.vpn_result.set(f"{name} · {state}")
            self.store.data["vpn_profile"] = name
            self.store.save()
            self.message.set("VPN connect command succeeded." if enabled else "VPN disconnect command succeeded.")
        def work():
            vpn_control(name, enabled)
            try:
                return vpn_state(name)
            except (OSError, ValueError, subprocess.SubprocessError):
                return "Check connection in system settings."
        self.start_job(work, done, "Contacting the system VPN service…")

    def get_vpn_status(self, name):
        self.start_job(lambda: vpn_state(name), lambda state: self.vpn_result.set(f"{name} · {state}"),
                       "Checking VPN status…")

    def save_quick_vpn(self, name):
        self.store.data["quick_vpn"] = name
        self.store.save()
        self.message.set(f"Quick Connect set to {name}." if name else "Quick Connect cleared.")
        self.render()

    def choose_game(self):
        game = filedialog.askopenfilename(parent=self.window, title="Choose a game executable",
                                         filetypes=[("Windows executable", "*.exe")])
        if game:
            self.store.data["game_executable"] = game
            self.store.save()
            self.render()

    def apply_game_priority(self, enabled):
        game = self.store.data.get("game_executable")
        if not game:
            self.message.set("Choose a game executable first.")
            return
        def done(_result):
            self.message.set("Windows traffic priority applied for this session." if enabled else "Windows traffic priority removed.")
        self.start_job(lambda: game_priority(game, enabled), done,
                       "Updating Windows traffic policy. Administrator access may be required…")

    def activity(self, entries, label, removable=False):
        self.text(self.content, label, 13, FG, BG, bold=True).pack(fill="x", pady=(2, 7))
        if not entries:
            self.panel(description="There are no files to show yet.")
            return
        holder = tk.Frame(self.content, bg=BG)
        holder.pack(fill="both", expand=True)
        table = ttk.Treeview(holder, columns=("file", "state", "detail"), show="headings", selectmode="browse")
        scroll = ttk.Scrollbar(holder, command=table.yview)
        scroll.pack(side="right", fill="y")
        table.pack(side="left", fill="both", expand=True)
        table.configure(yscrollcommand=scroll.set)
        for key, title, width in (("file", "File", 200), ("state", "Status", 125), ("detail", "Details", 300)):
            table.heading(key, text=title, anchor="w")
            table.column(key, width=width, minwidth=75)
        labels = {"clear": "No matches", "partial": "Partial scan", "threat": "Detected",
                  "quarantined": "Quarantined", "deleted": "Deleted", "error": "Error"}
        for index, entry in enumerate(entries):
            table.insert("", "end", iid=str(index), values=(entry["name"], labels[entry["status"]], entry["detail"]))
        if removable:
            def remove_selected():
                selection = table.selection()
                if selection:
                    self.delete_entry(entries[int(selection[0])])
                else:
                    self.message.set("Select a file to delete.")
            self.button(self.content, "Delete selected…", remove_selected).pack(anchor="w", pady=(11, 0))

    def scan_view(self):
        panel = self.panel("On-device scans", "Scan one or more files, up to 40 MiB each. File contents stay on this device.")
        buttons = self.controls(panel)
        self.action(buttons, "Choose files", self.pick_files, True)
        self.action(buttons, "Update scanner rules" if self.engine else "Set up scanner", self.update_rules)
        folder = self.store.data["folder"] or "No folder selected"
        monitor = self.panel("Download monitor", f"{folder}\nCompleted files are scanned while Deluxe Guard is running. Detections are quarantined when permissions allow.")
        buttons = self.controls(monitor)
        self.action(buttons, "Choose folder", self.choose_folder)
        if self.store.data["folder"]:
            self.action(buttons, "Stop monitoring" if self.monitor else "Start monitoring", self.toggle_monitor)
        self.activity(self.store.data["history"][:100], "Scan history")

    def quarantine_view(self):
        self.panel("Flagged files", "Review detections before deleting them. The app checks that the selected file still matches the scan.")
        pending = [entry for entry in self.store.data["history"] if entry["status"] in {"threat", "quarantined"}]
        self.activity(pending, "Detections", removable=True)

    def ping_view(self):
        if sys.platform == "win32":
            profile = self.store.data.get("game_executable")
            game = self.panel("Game traffic priority",
                              "Select an installed game’s .exe. Windows marks its outbound traffic for priority where your network honors QoS. Administrator access may be required.")
            self.text(game, Path(profile).name if profile else "No game selected", 10, GREEN).pack(anchor="w", pady=(8, 0))
            row = self.controls(game)
            self.action(row, "Choose game", self.choose_game)
            self.action(row, "Prioritize game", lambda: self.apply_game_priority(True), True)
            self.action(row, "Remove priority", lambda: self.apply_game_priority(False))
        panel = self.panel("Compare game endpoints", "Use hostnames or IPs published by your game. Each test sends five TCP connection attempts to the port you choose.")
        form = tk.Frame(panel, bg=CARD)
        form.pack(fill="x", pady=(10, 0))
        inputs = []
        for index, (label, width, value) in enumerate(zip(("Endpoint", "Compare with (optional)", "TCP port"), (21, 21, 6), self.ping_targets)):
            field = tk.Frame(form, bg=CARD)
            field.grid(row=0, column=index, sticky="w", padx=(0, 9))
            self.text(field, label, 9, MUTED).pack(anchor="w")
            entry = tk.Entry(field, bg=NAV, fg=FG, insertbackground=FG, relief="flat", width=width)
            entry.insert(0, value)
            entry.pack(ipady=5)
            inputs.append(entry)
        self.action(self.controls(panel), "Run endpoint test", lambda: self.ping(*(entry.get().strip() for entry in inputs)), True)
        for result in self.last_ping:
            if result["median"] is None:
                self.panel(f'{result["host"]} · No replies', "Check the host and TCP port.")
                continue
            previous = result["previous"]
            movement = f" · Previous median {previous} ms" if previous is not None else ""
            variation = f' · {result["variation"]} ms variation' if result["variation"] is not None else ""
            self.panel(f'{result["host"]} · {result["median"]} ms median',
                       f'{result["count"]}/5 replies · {result["best"]} ms fastest' + variation + movement)


    def vpn_view(self):
        panel = self.panel("Secure VPN", "Choose a saved VPN. If you’re setting up a VPN for the first time, add your provider’s profile in system settings, then refresh the list.")
        profiles = self.saved_vpns or []
        previous = self.store.data.get("vpn_profile")
        chosen = previous if previous in profiles else profiles[0] if profiles else ""
        self.text(panel, "VPN profile", 9, MUTED).pack(anchor="w", pady=(8, 1))
        profile = ttk.Combobox(panel, values=profiles, state="readonly" if profiles else "disabled", width=35)
        profile.set(chosen or ("No profiles found" if self.saved_vpns == [] else "Checking profiles"))
        profile.pack(anchor="w")
        row = self.controls(panel)
        if profiles:
            self.action(row, "VPN on", lambda: self.change_vpn(profile.get(), True), True)
            self.action(row, "VPN off", lambda: self.change_vpn(profile.get(), False))
            self.action(row, "Check status", lambda: self.get_vpn_status(profile.get()))
        self.action(row, "Open VPN settings", self.open_vpn, not profiles)
        self.action(row, "Refresh", self.refresh_vpns)
        tk.Label(panel, textvariable=self.vpn_result, font=(FONT, 9), bg=CARD, fg=MUTED, anchor="w").pack(fill="x", pady=(8, 0))
        if profiles:
            quick = self.store.data.get("quick_vpn")
            actions = self.controls(panel)
            self.action(actions, "Set Quick Connect", lambda: self.save_quick_vpn(profile.get()))
            if quick:
                self.action(actions, "Clear Quick Connect", lambda: self.save_quick_vpn(""))
                self.text(panel, f"Quick Connect: {quick}", 9, GREEN).pack(anchor="w", pady=(6, 0))

    def cleanup_view(self):
        storage = self.panel("Free up space", "Preview browser caches and supported temporary files at least one day old. Close open browsers before clearing their caches.")
        try:
            free = shutil.disk_usage(Path.home()).free
            self.text(storage, f"{cleanup.describe_size(free)} free on your home drive", 11, GREEN, bold=True).pack(anchor="w", pady=(8, 0))
        except OSError:
            pass
        self.action(self.controls(storage), "Preview cleanup", self.preview_cleanup, True)
        tk.Label(storage, textvariable=self.cleanup_summary, font=(FONT, 9), bg=CARD, fg=MUTED, anchor="w").pack(fill="x", pady=(8, 0))
        if self.cleanup_result is None:
            return
        candidates, capped = self.cleanup_result
        groups = {}
        for entry in candidates:
            group = groups.setdefault(entry.category, [0, 0])
            group[0] += 1
            group[1] += entry.bytes
        if not groups:
            self.panel("No eligible files", "No removable caches or temporary files were found in supported locations. Temporary files must be at least one day old.")
            return
        panel = self.panel("Choose categories", "The amount shown is an estimate." + (" This preview reached its file limit. Preview again after cleanup." if capped else ""))
        controls = {}
        for category, (count, size) in groups.items():
            checked = tk.BooleanVar(value=True)
            controls[category] = checked
            tk.Checkbutton(panel, text=f"{category} · {count:,} files · {cleanup.describe_size(size)}",
                           variable=checked, bg=CARD, fg=FG, selectcolor=NAV,
                           activebackground=CARD, activeforeground=FG, font=(FONT, 10)).pack(anchor="w", pady=(5, 0))
        self.action(self.controls(panel), "Clear selected files…",
                    lambda: self.run_cleanup([entry for entry in candidates if controls[entry.category].get()]), True)

    def preview_cleanup(self):
        def done(result):
            self.cleanup_result = result
            count = len(result[0])
            self.cleanup_summary.set(f"{count:,} eligible files found.")
            self.message.set("Cleanup preview ready.")
            if self.page == "Storage Cleanup":
                self.render()
        if self.busy:
            self.cleanup_summary.set("Another task is finishing. Try the preview again shortly.")
            return
        self.cleanup_summary.set("Looking for browser caches and temporary files…")
        self.start_job(cleanup.preview, done, "Checking supported cache locations…")

    def run_cleanup(self, candidates):
        if not candidates:
            self.message.set("Select at least one category.")
            return
        amount = cleanup.describe_size(sum(entry.bytes for entry in candidates))
        if not messagebox.askyesno("Clear selected files?",
                                  f"Permanently remove up to {len(candidates):,} files, estimated at {amount}?",
                                  parent=self.window):
            return
        def done(result):
            count, size, skipped = result
            self.cleanup_result = None
            self.cleanup_summary.set(f"{count:,} removed · {cleanup.describe_size(size)} estimated · {skipped:,} skipped")
            self.message.set("Storage cleanup complete.")
            if self.page == "Storage Cleanup":
                self.render()
        self.start_job(lambda: cleanup.remove(candidates), done, "Removing unchanged files from the preview…")


    def open_updates_from_overview(self):
        self.navigate("Updates")
        if not self.update_result:
            self.check_updates()

    def updates_view(self):
        panel = self.panel(f"Deluxe Guard {updater.VERSION}",
                           "Automatic checks download verified desktop releases from Deluxe Guard. Install a ready release when convenient.")
        automatic = tk.BooleanVar(value=self.store.data.get("automatic_updates", True))
        tk.Checkbutton(panel, text="Check for and download updates automatically", variable=automatic,
                       command=lambda: self.set_automatic_updates(automatic.get()), bg=CARD, fg=FG,
                       selectcolor=NAV, activebackground=CARD, activeforeground=FG,
                       font=(FONT, 10), anchor="w").pack(fill="x", pady=(10, 0))
        tk.Label(panel, textvariable=self.update_status, font=(FONT, 9), bg=CARD, fg=MUTED,
                 justify="left", anchor="w", wraplength=590).pack(fill="x", pady=(9, 0))
        row = self.controls(panel)
        self.action(row, "Check for updates", self.check_updates, self.update_result is None)
        if self.update_result:
            self.action(row, "Install update", self.install_update, True)

    def set_automatic_updates(self, enabled):
        self.store.data["automatic_updates"] = enabled
        self.store.data["updates_next"] = 0
        self.store.save()
        self.update_status.set("Automatic updates are on." if enabled else "Automatic updates are off. You can still check manually.")

    def tick_updates(self):
        due = self.store.data.get("updates_next", 0)
        if self.store.data.get("automatic_updates", True) and due <= time.time() and not self.busy and self.update_result is None:
            self.check_updates()
        self.window.after(30_000, self.tick_updates)

    def check_updates(self):
        if self.busy:
            self.update_status.set("Deluxe Guard is busy. Try again after the current task finishes.")
            return
        self.update_status.set("Checking the official release feed…")
        def work():
            try:
                return updater.check_and_stage(self.store.directory / "updates"), None
            except (OSError, ValueError) as error:
                return None, str(error)

        def done(outcome):
            update, error = outcome
            if error:
                self.store.data["updates_next"] = time.time() + 3600
                self.update_status.set(f"Could not check for or download an update. {error}")
            elif update:
                self.update_result = update
                self.store.data["updates_next"] = 0
                self.update_status.set(f"Version {update[0].version} is verified and ready to install.")
                self.message.set(f"Deluxe Guard {update[0].version} is ready. Open Updates to install it.")
            else:
                self.update_result = None
                self.store.data["updates_next"] = time.time() + 86400
                self.update_status.set("You’re up to date.")
            self.store.save()
            if self.page == "Updates" or (update and self.page == "Overview"):
                self.render()
        self.start_job(work, done, "Checking for updates…")

    def install_update(self):
        if not self.update_result:
            return
        if self.busy or self.full_cancel is not None:
            self.update_status.set("Wait for the current scan or task to finish before installing.")
            return
        package, path = self.update_result
        windows = package.platform == "windows-x64"
        prompt = "Deluxe Guard will close and open Windows Setup." if windows else (
            "The verified update folder will open. Extract the portable archive into the location you use for Deluxe Guard."
            if package.platform == "linux-portable-x64" else
            "Deluxe Guard will open the verified package. Follow your operating system’s installation steps.")
        if not messagebox.askyesno(f"Install Deluxe Guard {package.version}?", prompt, parent=self.window):
            return

        def work():
            try:
                updater.open_installer(package, path)
                return None
            except (OSError, ValueError) as error:
                return str(error)

        def done(error):
            if error:
                self.update_status.set(error)
            elif windows:
                self.window.destroy()
            else:
                self.update_status.set(f"Opened the verified update at {path}.")
        self.start_job(work, done, "Verifying the installer before opening…")

    def account_view(self):
        if self.account is None:
            panel = self.panel("Create your Deluxe Main account" if self.create_account else "Sign in to Deluxe Main",
                               "This account and its linked identity checklists are stored on this device.")
            fields = {}
            labels = ["Name", "Email", "Password"] if self.create_account else ["Email", "Password"]
            for label in labels:
                self.text(panel, label, 10, MUTED, bold=True).pack(anchor="w", pady=(8, 2))
                field = tk.Entry(panel, bg=NAV, fg=FG, insertbackground=FG, relief="flat", width=44,
                                 font=(FONT, 11), show="*" if label == "Password" else "")
                field.pack(anchor="w", ipady=5)
                fields[label] = field
            def submit():
                values = {label: entry.get() for label, entry in fields.items()}
                try:
                    self.account = self.store.authenticate(values["Email"], values["Password"], values.get("Name"))
                except (OSError, ValueError) as error:
                    self.message.set(str(error))
                    return
                self.message.set("Signed in to Deluxe Main.")
                self.render()
            buttons = self.controls(panel)
            self.action(buttons, "Create account" if self.create_account else "Sign in", submit, True)
            self.action(buttons, "Back to sign in" if self.create_account else "Create Deluxe Main account", self.switch_auth)
            return
        profile = self.store.data["users"][self.account]
        panel = self.panel(profile["name"], "Track security steps for each linked address.")
        buttons = self.controls(panel)
        self.action(buttons, "Link email address", self.link_identity, True)
        self.action(buttons, "Sign out", self.sign_out)

        panel = self.panel("Linked identities")
        holder = tk.Frame(panel, bg=CARD)
        holder.pack(fill="x")
        identity = tk.StringVar(value=self.account)
        picker = ttk.Combobox(holder, textvariable=identity, values=list(profile["identities"]), state="readonly", width=38)
        picker.pack(anchor="w", pady=(8, 7))
        check_panel = tk.Frame(holder, bg=CARD)
        check_panel.pack(fill="x")
        def show_checks():
            for widget in check_panel.winfo_children():
                widget.destroy()
            checks = profile["identities"][identity.get()]
            for key, description in CHECKLIST.items():
                value = tk.BooleanVar(value=key in checks)
                def update(flag=value, name=key):
                    if flag.get():
                        checks.append(name)
                    else:
                        checks.remove(name)
                    self.store.save()
                    self.message.set("Identity checklist saved.")
                control = tk.Checkbutton(check_panel, text=description, variable=value, command=update, bg=CARD,
                                         fg=FG, selectcolor=NAV, activebackground=CARD, activeforeground=FG,
                                         font=(FONT, 10))
                control.pack(anchor="w")
        picker.bind("<<ComboboxSelected>>", lambda _event: show_checks())
        show_checks()

    def switch_auth(self):
        self.create_account = not self.create_account
        self.render()

    def sign_out(self):
        self.account = None
        self.create_account = False
        self.message.set("Signed out.")
        self.render()

    def link_identity(self):
        value = simpledialog.askstring("Link an account", "Enter an email address:", parent=self.window)
        if not value:
            return
        address = value.strip().lower()
        if len(address) > 180 or not EMAIL.fullmatch(address):
            self.message.set("Enter a valid email address.")
            return
        self.store.data["users"][self.account]["identities"].setdefault(address, [])
        self.store.save()
        self.render()

    def start_job(self, work, done, label):
        if self.busy:
            self.message.set("Another task is running. Try again once it finishes.")
            return
        self.busy = True
        self.message.set(label)
        def run():
            try:
                self.results.put((done, work(), None))
            except Exception as error:
                self.results.put((done, None, str(error)))
        Thread(target=run, daemon=True).start()

    def drain_results(self):
        self.drain_full_scan()
        self.drain_device_watch()
        try:
            monitor, records, monitor_error = self.monitor_results.get_nowait()
        except Empty:
            pass
        else:
            if records:
                self.record_scans(records, announce=any(record["status"] == "quarantined" for record in records))
            if monitor_error and monitor is self.monitor:
                self.message.set(f"Download folder monitoring paused: {monitor_error}")
        if self.show_request and self.show_request.exists():
            stamp = self.show_request.stat().st_mtime_ns
            if stamp != self.show_stamp:
                self.show_stamp = stamp
                self.window.deiconify()
                self.window.lift()
        try:
            done, result, error = self.results.get_nowait()
        except Empty:
            pass
        else:
            self.busy = False
            if error:
                self.message.set(error)
            else:
                try:
                    done(result)
                except (OSError, ValueError) as failure:
                    self.message.set(str(failure))
        self.window.after(120, self.drain_results)

    def update_rules(self):
        def done(_result):
            self.engine = scanner.ready()
            self.sync_device_watch()
            self.message.set("Scanner rules updated." if self.engine else "Scanner rules could not be loaded.")
            self.render()
        self.start_job(lambda: build_database(scanner.DATABASE), done, "Downloading and compiling scanner rules…")

    def pick_files(self):
        if not self.engine:
            self.update_rules()
            return
        files = filedialog.askopenfilenames(title="Choose downloads to scan", parent=self.window)
        if files:
            self.start_job(lambda: [self.scan_record(Path(file)) for file in files], self.record_scans, "Scanning files on this device…")

    def scan_record(self, path, stamp=None):
        original_name = path.name
        try:
            result = scan_file(path)
            if stamp and result["status"] == "threat":
                try:
                    if not digest_matches(path, result["digest"]):
                        raise ValueError("File changed before quarantine.")
                    path = quarantine(path, path.parent, stamp)
                    result["status"] = "quarantined"
                except (OSError, ValueError) as error:
                    result["detail"] += f" · Could not quarantine: {error}"
        except (OSError, ValueError) as error:
            result = {"status": "error", "detail": str(error)}
        return {**result, "name": original_name, "path": str(path),
                "date": datetime.now().isoformat(timespec="seconds")}

    def record_scans(self, records, announce=True):
        if not records:
            self.message.set("Monitoring downloads.")
            return
        history = records[::-1] + self.store.data["history"]
        self.store.data["total"] = self.store.data.get("total", len(self.store.data["history"])) + len(records)
        self.store.data["history"] = [entry for index, entry in enumerate(history)
                                      if index < 120 or entry["status"] in {"threat", "quarantined"}]
        self.store.save()
        detections = sum(record["status"] in {"threat", "quarantined"} for record in records)
        if announce:
            self.message.set(f"Scanned {len(records)} files. {detections} detections.")
        if self.page in {"Overview", "Malware Scanner", "Quarantine"}:
            self.render()

    def choose_folder(self):
        preferred = Path.home() / "Downloads"
        folder = filedialog.askdirectory(parent=self.window, initialdir=str(preferred) if preferred.is_dir() else str(Path.home()))
        if folder:
            self.store.data["folder"] = folder
            self.store.data["monitor"] = True
            self.store.save()
            self.monitor = DownloadMonitor(Path(folder))
            self.message.set(f"Watching {folder}")
            self.render()
            if not self.engine:
                self.update_rules()

    def toggle_monitor(self):
        self.monitor = None if self.monitor else DownloadMonitor(Path(self.store.data["folder"]))
        self.store.data["monitor"] = bool(self.monitor)
        self.store.save()
        self.message.set("Download monitor started." if self.monitor else "Download monitor stopped.")
        self.render()

    def poll_monitor(self):
        self.sync_device_watch()
        monitor = self.monitor
        if self.engine and monitor and (self.monitor_job is None or not self.monitor_job.is_alive()):
            def work():
                records = []
                try:
                    for path, stamp in monitor.candidates():
                        if self.monitor is not monitor:
                            break
                        records.append(self.scan_record(path, stamp))
                        monitor.checked[path] = stamp
                except OSError as error:
                    self.monitor_results.put((monitor, records, str(error)))
                else:
                    self.monitor_results.put((monitor, records, None))
            self.monitor_job = Thread(target=work, daemon=True)
            self.monitor_job.start()
        self.window.after(3200, self.poll_monitor)

    def delete_entry(self, entry):
        if not messagebox.askyesno("Permanently delete file?", f'Delete "{entry["name"]}" from this device?', parent=self.window):
            return
        def work():
            path = Path(entry["path"])
            stamp = file_stamp(regular(path))
            if not digest_matches(path, entry["digest"]) or file_stamp(regular(path)) != stamp:
                raise ValueError("The file has changed. Scan it again before deleting.")
            path.unlink()
        def done(_result):
            entry.update(status="deleted", detail="Removed from this device.")
            self.store.save()
            self.message.set("Flagged file deleted.")
            self.render()
        self.start_job(work, done, "Verifying the file before deletion…")

    def ping(self, host, comparison="", port_text="443"):
        hosts = list(dict.fromkeys([value for value in (host, comparison) if value]))
        allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:"
        if not host or any(len(value) > 253 or any(char not in allowed for char in value) for value in hosts):
            self.message.set("Enter a hostname or IP address.")
            return
        if not port_text.isascii() or not port_text.isdigit() or len(port_text) > 5 or not 1 <= int(port_text) <= 65535:
            self.message.set("Enter a TCP port from 1 to 65535.")
            return

        port = int(port_text)
        previous = {item["host"]: item["median"] for item in self.last_ping if item["port"] == port}
        def work():
            results = []
            for endpoint in hosts:
                samples = []
                try:
                    address = socket.getaddrinfo(endpoint, port, type=socket.SOCK_STREAM)[0]
                except OSError:
                    address = None
                if address:
                    family, socktype, protocol, _, target = address
                    for _ in range(5):
                        try:
                            with socket.socket(family, socktype, protocol) as connection:
                                connection.settimeout(1.6)
                                started = time.monotonic()
                                connection.connect(target)
                                samples.append((time.monotonic() - started) * 1000)
                        except OSError:
                            continue
                deltas = [abs(current - prior) for prior, current in zip(samples, samples[1:])]
                results.append({"host": endpoint, "port": port, "count": len(samples),
                                "median": round(median(samples)) if samples else None,
                                "best": round(min(samples)) if samples else None,
                                "variation": round(sum(deltas) / len(deltas)) if deltas else None,
                                "previous": previous.get(endpoint)})
            return results
        def done(results):
            self.last_ping = results
            self.ping_targets = (host, comparison, str(port))
            self.message.set("Endpoint test complete.")
            if self.page == "Ping Booster":
                self.render()
        self.start_job(work, done, "Measuring endpoint latency…")


    def open_vpn(self):
        try:
            if sys.platform == "win32":
                os.startfile("ms-settings:network-vpn")
            elif sys.platform == "darwin":
                subprocess.Popen(["open", "x-apple.systempreferences:com.apple.Network-Settings.extension"])
            else:
                subprocess.Popen(["nm-connection-editor"])
        except OSError:
            self.message.set("Open your system’s network settings or use your VPN provider’s app.")


def main():
    if "--version" in sys.argv:
        print(f"Deluxe Guard {updater.VERSION}")
        return
    directory = data_folder()
    session, request = claim_instance(directory)
    if session is None:
        return
    window = tk.Tk()
    try:
        DeluxeGuard(window, directory, request)
        if "--minimized" in sys.argv:
            window.after(90, window.iconify)
    except (OSError, ValueError) as error:
        messagebox.showerror("Deluxe Guard", str(error), parent=window)
        window.destroy()
        return
    window.mainloop()


if __name__ == "__main__":
    main()
