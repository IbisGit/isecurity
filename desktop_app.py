"""Deluxe Guard's native desktop window."""
from datetime import datetime
from pathlib import Path
import os
from queue import Empty, Queue
import socket
from statistics import median
import subprocess
import sys
from threading import Event, Thread
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

import scanner
from desktop.core import (
    CHECKLIST, EMAIL, DownloadMonitor, Storage, data_folder, digest_matches, file_stamp,
    quarantine, regular, scan_file,
)
from desktop.protection import claim_instance, game_priority, scan_roots, set_startup, vpn_control, vpn_profiles, walk_files
from setup_scanner import build_database

BG, NAV, CARD, EDGE = "#0b1118", "#101923", "#141f2a", "#243545"
FG, MUTED, GREEN, RED = "#eef5fa", "#9aabbb", "#54e5a5", "#ffadb5"
PAGES = ("Overview", "24/7 Security", "Malware Scanner", "Quarantine", "Ping Booster", "Secure VPN", "Deluxe Main")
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
        self.account = None
        self.create_account = False
        self.last_ping = None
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
        self.render()
        self.window.after(120, self.drain_results)
        self.window.after(2600, self.poll_monitor)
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
            "Ping Booster": self.ping_view, "Secure VPN": self.vpn_view, "Deluxe Main": self.account_view,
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
        self.action(controls, "Scan files", self.pick_files)
        summary = tk.Label(hero, textvariable=self.full_summary, font=(FONT, 9), fg=MUTED, bg=CARD, anchor="w")
        summary.pack(fill="x", pady=(9, 0))
        if self.full_cancel is not None:
            self.action(controls, "Cancel scan", self.full_cancel.set)
        stats = tk.Frame(self.content, bg=BG)
        stats.pack(fill="x", pady=(2, 14))
        for index, (label, value) in enumerate((
            ("Files scanned", str(self.store.data.get("total", len(history)))),
            ("Awaiting review", str(len(pending))),
            ("Download monitor", "On" if self.monitor else "Off"),
        )):
            stats.columnconfigure(index, weight=1, uniform="stats")
            tile = tk.Frame(stats, bg=CARD, highlightbackground=EDGE, highlightthickness=1, padx=13, pady=11)
            tile.grid(row=0, column=index, sticky="ew", padx=(0, 6))
            self.text(tile, label, 9, MUTED).pack(fill="x")
            self.text(tile, value, 19, GREEN, bold=True).pack(fill="x")
        self.activity(history[:12], "Recent scans")

    def start_full_scan(self):
        if self.full_cancel is not None:
            self.message.set("A whole PC scan is already running.")
            return
        if not self.engine:
            self.message.set("Set up the scanner first, then select Whole PC Scan again.")
            self.navigate("Malware Scanner")
            return
        cancel = Event()
        self.full_cancel = cancel
        self.full_summary.set("Scanning readable files on local disks…")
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
        description = "Starts at sign-in and keeps watching your selected download folder while you stay signed in."
        panel = self.panel("Continuous download protection", description)
        self.text(panel, "● On" if active and self.engine and self.monitor else "● Setup needed" if active else "● Off",
                  color=GREEN if active and self.engine and self.monitor else MUTED, bold=True).pack(anchor="w", pady=(8, 0))
        row = self.controls(panel)
        self.action(row, "Turn off 24/7 Security" if active else "Turn on 24/7 Security", self.toggle_always_on, True)
        self.action(row, "Choose downloads folder", self.choose_folder)
        if active:
            self.action(row, "Quit Deluxe Guard", self.confirm_quit)
        self.vpn_view()

    def toggle_always_on(self):
        enabled = not self.store.data.get("always_on")
        if enabled and not self.monitor:
            self.choose_folder()
            if not self.monitor:
                return
        try:
            set_startup(enabled)
            self.store.data["always_on"] = enabled
            if not enabled:
                self.monitor = None
                self.store.data["monitor"] = False
            self.store.save()
        except (OSError, ValueError) as error:
            self.message.set(str(error))
            return
        self.message.set("24/7 Security is enabled for this sign-in." if enabled else "24/7 Security is off.")
        self.render()

    def close_window(self):
        if self.store.data.get("always_on"):
            self.window.iconify()
            return
        self.window.destroy()

    def confirm_quit(self):
        if messagebox.askyesno("Pause protection?", "Download monitoring stops until Deluxe Guard opens again.", parent=self.window):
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
        def done(_result):
            self.store.data["vpn_profile"] = name
            self.store.save()
            self.message.set("VPN connect command succeeded." if enabled else "VPN disconnect command succeeded.")
        self.start_job(lambda: vpn_control(name, enabled), done, "Contacting the system VPN service…")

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
        panel = self.panel("Latency test", "Measure five TCP connection times to port 443. Enter a host published by your game or an endpoint you want to compare.")
        target = tk.Entry(panel, bg=NAV, fg=FG, insertbackground=FG, relief="flat", font=(FONT, 12), width=36)
        target.insert(0, self.last_ping["host"] if self.last_ping else "1.1.1.1")
        target.pack(anchor="w", ipady=6, pady=(13, 2))
        self.action(self.controls(panel), "Run latency test", lambda: self.ping(target.get().strip()), True)
        if self.last_ping:
            result = self.last_ping
            self.panel(f'{result["median"]} ms median', f'{result["count"]}/5 replies · {result["best"]} ms fastest' + (
                f' · Previous {result["previous"]} ms' if result["previous"] is not None else ""))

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
        self.action(row, "Open VPN settings", self.open_vpn, not profiles)
        self.action(row, "Refresh profiles", self.refresh_vpns)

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

    def record_scans(self, records):
        if not records:
            self.message.set("Monitoring downloads.")
            return
        history = records[::-1] + self.store.data["history"]
        self.store.data["total"] = self.store.data.get("total", len(self.store.data["history"])) + len(records)
        self.store.data["history"] = [entry for index, entry in enumerate(history)
                                      if index < 120 or entry["status"] in {"threat", "quarantined"}]
        self.store.save()
        detections = sum(record["status"] in {"threat", "quarantined"} for record in records)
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
        if self.store.data.get("always_on") and self.monitor:
            self.toggle_always_on()
            return
        self.monitor = None if self.monitor else DownloadMonitor(Path(self.store.data["folder"]))
        self.store.data["monitor"] = bool(self.monitor)
        self.store.save()
        self.message.set("Download monitor started." if self.monitor else "Download monitor stopped.")
        self.render()

    def poll_monitor(self):
        monitor = self.monitor
        if self.engine and monitor and not self.busy:
            def work():
                records = []
                for path, stamp in monitor.candidates():
                    if self.monitor is not monitor:
                        break
                    records.append(self.scan_record(path, stamp))
                    monitor.checked[path] = stamp
                return records
            self.start_job(work, self.record_scans, "Checking downloads…")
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

    def ping(self, host):
        if not host or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:" for character in host):
            self.message.set("Enter a hostname or IP address.")
            return
        def work():
            samples = []
            addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            family, socktype, protocol, _, address = addresses[0]
            for _ in range(5):
                try:
                    with socket.socket(family, socktype, protocol) as connection:
                        connection.settimeout(2)
                        start = time.monotonic()
                        connection.connect(address)
                        samples.append(round((time.monotonic() - start) * 1000))
                except OSError:
                    continue
            if not samples:
                raise ValueError("No replies on TCP port 443.")
            return {"host": host, "count": len(samples), "median": round(median(samples)), "best": min(samples),
                    "previous": self.last_ping["median"] if self.last_ping and self.last_ping["host"] == host else None}
        def done(result):
            self.last_ping = result
            self.message.set("Latency test complete.")
            if self.page == "Ping Booster":
                self.render()
        self.start_job(work, done, "Measuring latency…")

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
        print("Deluxe Guard 1.1.0")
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
