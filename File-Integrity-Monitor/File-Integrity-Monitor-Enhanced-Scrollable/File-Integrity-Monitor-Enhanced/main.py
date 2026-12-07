"""
main.py
-------
CustomTkinter desktop GUI for the File Integrity Monitor.

Threading (why it is needed)
----------------------------
CustomTkinter / Tkinter run on the main thread. If we scanned the folder
in a `while True` loop on that same thread, the window would freeze
(buttons would not respond).

So we use two threads:

- Main thread: draws the GUI and handles clicks
- Background thread: periodically scans the folder

The background thread must not update widgets directly. It asks the main
thread to do that with `self.after(0, ...)`.

Stopping: we set a threading.Event. The loop checks that event instead of
using a long `time.sleep()`, so Stop Monitoring can take effect quickly.
"""

import threading
import tkinter.filedialog as filedialog
import tkinter.messagebox as messagebox
from datetime import datetime
from tkinter import ttk

import customtkinter as ctk

import audit_logger
import email_alert
from config import (
    APP_TITLE,
    COLOR_CRITICAL,
    COLOR_INFO,
    COLOR_SAFE,
    COLOR_STOPPED,
    COLOR_WARNING,
    DEFAULT_INTERVAL_SECONDS,
    MAX_INTERVAL_SECONDS,
    MIN_INTERVAL_SECONDS,
    WINDOW_HEIGHT,
    WINDOW_WIDTH,
)
from monitor import FileMonitor, MonitorError, count_files_in_folder, validate_folder

MAX_EVENT_ROWS = 100


class FileIntegrityApp(ctk.CTk):
    """Main application window."""

    def __init__(self):
        super().__init__()

        self.title(APP_TITLE)
        self.geometry(f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}")
        self.minsize(820, 700)

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        # Monitoring state
        self.file_monitor = None
        self.stop_event = threading.Event()
        self.monitor_thread = None
        self.is_monitoring = False
        self.interval_seconds = DEFAULT_INTERVAL_SECONDS

        # Session statistics (reset each time monitoring starts)
        self.stat_created = 0
        self.stat_modified = 0
        self.stat_deleted = 0

        audit_logger.setup_audit_logger()
        self._build_layout()
        self._load_email_fields_from_env()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------
    def _build_layout(self):
        # Put the complete interface inside a vertically scrollable container.
        # This keeps every section accessible on shorter laptop displays.
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.content = ctk.CTkScrollableFrame(self, corner_radius=0)
        self.content.grid(row=0, column=0, sticky="nsew")
        self.content.grid_columnconfigure(0, weight=1)

        self._build_header()
        self._build_folder_controls()
        self._build_status_and_stats()
        self._build_events_table()
        self._build_action_buttons()
        self._build_email_section()

    def _build_header(self):
        header = ctk.CTkFrame(self.content, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=20, pady=(18, 8))

        ctk.CTkLabel(
            header,
            text="FILE INTEGRITY MONITOR",
            font=ctk.CTkFont(size=24, weight="bold"),
        ).pack(anchor="w")

        ctk.CTkLabel(
            header,
            text="Recursive folder monitoring using SHA-256 file integrity checks",
            font=ctk.CTkFont(size=13),
            text_color="gray70",
        ).pack(anchor="w", pady=(2, 0))

    def _build_folder_controls(self):
        frame = ctk.CTkFrame(self.content)
        frame.grid(row=1, column=0, sticky="ew", padx=20, pady=8)
        frame.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(frame, text="Selected Folder:", font=ctk.CTkFont(weight="bold")).grid(
            row=0, column=0, padx=(16, 8), pady=(14, 6), sticky="w"
        )

        self.folder_entry = ctk.CTkEntry(frame, placeholder_text="No folder selected")
        self.folder_entry.grid(row=0, column=1, padx=8, pady=(14, 6), sticky="ew")

        self.browse_button = ctk.CTkButton(
            frame, text="Browse", width=110, command=self._browse_folder
        )
        self.browse_button.grid(row=0, column=2, padx=(8, 16), pady=(14, 6))

        ctk.CTkLabel(frame, text="Monitoring Interval:", font=ctk.CTkFont(weight="bold")).grid(
            row=1, column=0, padx=(16, 8), pady=6, sticky="w"
        )

        interval_row = ctk.CTkFrame(frame, fg_color="transparent")
        interval_row.grid(row=1, column=1, padx=8, pady=6, sticky="w")

        self.interval_entry = ctk.CTkEntry(interval_row, width=70)
        self.interval_entry.insert(0, str(DEFAULT_INTERVAL_SECONDS))
        self.interval_entry.pack(side="left")

        ctk.CTkLabel(interval_row, text="seconds").pack(side="left", padx=(8, 0))

        buttons = ctk.CTkFrame(frame, fg_color="transparent")
        buttons.grid(row=2, column=0, columnspan=3, padx=16, pady=(8, 14), sticky="w")

        self.start_button = ctk.CTkButton(
            buttons,
            text="Start Monitoring",
            fg_color="#1f8a4c",
            hover_color="#176b3a",
            width=160,
            command=self._start_monitoring,
        )
        self.start_button.pack(side="left", padx=(0, 10))

        self.stop_button = ctk.CTkButton(
            buttons,
            text="Stop Monitoring",
            fg_color=COLOR_CRITICAL,
            hover_color="#c0392b",
            width=160,
            state="disabled",
            command=self._stop_monitoring,
        )
        self.stop_button.pack(side="left")

    def _build_status_and_stats(self):
        frame = ctk.CTkFrame(self.content)
        frame.grid(row=2, column=0, sticky="ew", padx=20, pady=8)
        frame.grid_columnconfigure((0, 1, 2, 3, 4), weight=1)

        status_row = ctk.CTkFrame(frame, fg_color="transparent")
        status_row.grid(row=0, column=0, columnspan=5, sticky="ew", padx=16, pady=(12, 6))

        ctk.CTkLabel(status_row, text="Status:", font=ctk.CTkFont(weight="bold")).pack(
            side="left"
        )
        self.status_label = ctk.CTkLabel(
            status_row,
            text="● Stopped",
            text_color=COLOR_STOPPED,
            font=ctk.CTkFont(size=14, weight="bold"),
        )
        self.status_label.pack(side="left", padx=(8, 0))

        self.message_label = ctk.CTkLabel(
            status_row,
            text="Select a folder and click Start Monitoring.",
            text_color=COLOR_INFO,
        )
        self.message_label.pack(side="left", padx=(18, 0))

        ctk.CTkLabel(
            frame, text="Statistics", font=ctk.CTkFont(size=15, weight="bold")
        ).grid(row=1, column=0, columnspan=5, sticky="w", padx=16, pady=(8, 4))

        self.files_label = self._stat_card(frame, 2, 0, "Files Monitored", "0")
        self.created_label = self._stat_card(frame, 2, 1, "Files Created", "0")
        self.modified_label = self._stat_card(frame, 2, 2, "Files Modified", "0")
        self.deleted_label = self._stat_card(frame, 2, 3, "Files Deleted", "0")
        self.total_label = self._stat_card(frame, 2, 4, "Total Events", "0")

        # Extra padding under the cards
        ctk.CTkLabel(frame, text="").grid(row=3, column=0, pady=4)

    def _stat_card(self, parent, row, column, title, value):
        card = ctk.CTkFrame(parent)
        card.grid(row=row, column=column, padx=8, pady=(0, 8), sticky="ew")

        ctk.CTkLabel(card, text=title, text_color="gray70", font=ctk.CTkFont(size=12)).pack(
            pady=(8, 0)
        )
        value_label = ctk.CTkLabel(
            card, text=value, font=ctk.CTkFont(size=20, weight="bold")
        )
        value_label.pack(pady=(0, 8))
        return value_label

    def _build_events_table(self):
        frame = ctk.CTkFrame(self.content)
        frame.grid(row=4, column=0, sticky="nsew", padx=20, pady=8)
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            frame, text="Recent Events", font=ctk.CTkFont(size=15, weight="bold")
        ).grid(row=0, column=0, sticky="w", padx=16, pady=(12, 6))

        table_holder = ctk.CTkFrame(frame, fg_color="transparent")
        table_holder.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))
        table_holder.grid_columnconfigure(0, weight=1)
        table_holder.grid_rowconfigure(0, weight=1)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Events.Treeview",
            background="#2b2b2b",
            foreground="white",
            fieldbackground="#2b2b2b",
            rowheight=28,
            borderwidth=0,
            font=("Helvetica", 12),
        )
        style.configure(
            "Events.Treeview.Heading",
            background="#1f6aa5",
            foreground="white",
            relief="flat",
            font=("Helvetica", 11, "bold"),
        )
        style.map("Events.Treeview", background=[("selected", "#1f6aa5")])

        columns = ("time", "file", "event")
        self.events_tree = ttk.Treeview(
            table_holder,
            columns=columns,
            show="headings",
            style="Events.Treeview",
        )
        self.events_tree.heading("time", text="TIME")
        self.events_tree.heading("file", text="FILE")
        self.events_tree.heading("event", text="EVENT")
        self.events_tree.column("time", width=140, anchor="w")
        self.events_tree.column("file", width=420, anchor="w")
        self.events_tree.column("event", width=160, anchor="center")

        self.events_tree.tag_configure("FILE_CREATED", foreground=COLOR_INFO)
        self.events_tree.tag_configure("FILE_MODIFIED", foreground=COLOR_WARNING)
        self.events_tree.tag_configure("FILE_DELETED", foreground=COLOR_CRITICAL)

        scrollbar = ttk.Scrollbar(
            table_holder, orient="vertical", command=self.events_tree.yview
        )
        self.events_tree.configure(yscrollcommand=scrollbar.set)

        self.events_tree.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")

    def _build_action_buttons(self):
        frame = ctk.CTkFrame(self.content, fg_color="transparent")
        frame.grid(row=5, column=0, sticky="ew", padx=20, pady=(0, 8))

        ctk.CTkButton(
            frame, text="Clear Events", width=140, command=self._clear_events_table
        ).pack(side="left")

        ctk.CTkButton(
            frame,
            text="View Audit Logs",
            width=160,
            fg_color=COLOR_INFO,
            hover_color="#2471a3",
            command=self._open_audit_log_window,
        ).pack(side="left", padx=10)

    def _build_email_section(self):
        frame = ctk.CTkFrame(self.content)
        frame.grid(row=6, column=0, sticky="ew", padx=20, pady=(0, 18))
        frame.grid_columnconfigure((1, 3), weight=1)

        ctk.CTkLabel(
            frame, text="Email Alerts (optional)", font=ctk.CTkFont(size=15, weight="bold")
        ).grid(row=0, column=0, columnspan=4, sticky="w", padx=16, pady=(12, 4))

        self.email_enabled = ctk.CTkCheckBox(
            frame, text="Enable Email Alerts", command=self._on_email_toggle
        )
        self.email_enabled.grid(row=1, column=0, columnspan=2, sticky="w", padx=16, pady=4)

        self.email_hint = ctk.CTkLabel(
            frame,
            text="Sender = Gmail that owns the App Password. Receiver = where alerts arrive. Normal Gmail passwords will fail.",
            text_color="gray70",
            font=ctk.CTkFont(size=12),
        )
        self.email_hint.grid(row=1, column=2, columnspan=2, sticky="w", padx=8, pady=4)

        ctk.CTkLabel(frame, text="Sender:").grid(
            row=2, column=0, sticky="w", padx=(16, 8), pady=4
        )
        self.sender_entry = ctk.CTkEntry(frame, placeholder_text="replacehere@gmail.com")
        self.sender_entry.grid(row=2, column=1, sticky="ew", padx=8, pady=4)

        ctk.CTkLabel(frame, text="Receiver:").grid(
            row=2, column=2, sticky="w", padx=(8, 8), pady=4
        )
        self.receiver_entry = ctk.CTkEntry(frame, placeholder_text="itsmaansari@gmail.com")
        self.receiver_entry.grid(row=2, column=3, sticky="ew", padx=(8, 16), pady=4)

        ctk.CTkLabel(frame, text="SMTP Server:").grid(
            row=3, column=0, sticky="w", padx=(16, 8), pady=4
        )
        self.smtp_entry = ctk.CTkEntry(frame)
        self.smtp_entry.insert(0, "smtp.gmail.com")
        self.smtp_entry.grid(row=3, column=1, sticky="ew", padx=8, pady=4)

        ctk.CTkLabel(frame, text="SMTP Port:").grid(
            row=3, column=2, sticky="w", padx=(8, 8), pady=4
        )
        self.port_entry = ctk.CTkEntry(frame)
        self.port_entry.insert(0, "587")
        self.port_entry.grid(row=3, column=3, sticky="ew", padx=(8, 16), pady=4)

        ctk.CTkLabel(frame, text="App Password:").grid(
            row=4, column=0, sticky="w", padx=(16, 8), pady=(4, 12)
        )
        self.password_entry = ctk.CTkEntry(
            frame, show="*", placeholder_text="16-character App Password"
        )
        self.password_entry.grid(row=4, column=1, sticky="ew", padx=8, pady=(4, 12))

        self.test_email_button = ctk.CTkButton(
            frame,
            text="Send Test Email",
            width=160,
            command=self._send_test_email,
        )
        self.test_email_button.grid(row=4, column=3, sticky="e", padx=(8, 16), pady=(4, 12))

        self.email_status_label = ctk.CTkLabel(
            frame,
            text="Email status: fill Sender, Receiver, and a Gmail App Password, then click Send Test Email.",
            text_color="gray70",
            wraplength=860,
            justify="left",
        )
        self.email_status_label.grid(
            row=5, column=0, columnspan=4, sticky="w", padx=16, pady=(0, 12)
        )

    # ------------------------------------------------------------------
    # Folder selection
    # ------------------------------------------------------------------
    def _browse_folder(self):
        if self.is_monitoring:
            self._set_message("Stop monitoring before choosing a different folder.", COLOR_WARNING)
            return

        selected = filedialog.askdirectory(title="Select a folder to monitor")
        if not selected:
            return

        ok, error_text = validate_folder(selected)
        if not ok:
            self._set_message(error_text, COLOR_CRITICAL)
            return

        self.folder_entry.delete(0, "end")
        self.folder_entry.insert(0, selected)

        file_count = count_files_in_folder(selected)
        self.files_label.configure(text=str(file_count))
        self._set_message(
            f"Folder selected. {file_count} file(s) found (including subfolders).",
            COLOR_INFO,
        )

    # ------------------------------------------------------------------
    # Start / stop
    # ------------------------------------------------------------------
    def _start_monitoring(self):
        if self.is_monitoring:
            self._set_message("Monitoring is already running.", COLOR_WARNING)
            return

        folder = self.folder_entry.get().strip()
        ok, error_text = validate_folder(folder)
        if not ok:
            self._set_message(error_text, COLOR_CRITICAL)
            return

        interval_ok, interval_or_error = self._read_interval()
        if not interval_ok:
            self._set_message(interval_or_error, COLOR_CRITICAL)
            return

        self.interval_seconds = interval_or_error

        try:
            self.file_monitor = FileMonitor(folder)
            baseline = self.file_monitor.create_baseline()
        except MonitorError as error:
            self._set_message(str(error), COLOR_CRITICAL)
            return
        except OSError as error:
            self._set_message(f"Could not create baseline: {error}", COLOR_CRITICAL)
            return

        self.stat_created = 0
        self.stat_modified = 0
        self.stat_deleted = 0
        self._update_statistics(len(baseline))

        self.stop_event.clear()
        self.is_monitoring = True
        self.monitor_thread = threading.Thread(
            target=self._monitor_loop,
            name="file-monitor",
            daemon=True,
        )
        self.monitor_thread.start()

        self._set_running_state(True)
        self._set_message(
            f"Baseline created with {len(baseline)} file(s). Checking every {self.interval_seconds}s.",
            COLOR_SAFE,
        )

    def _stop_monitoring(self):
        if not self.is_monitoring:
            self._set_message("Monitoring is not running.", COLOR_WARNING)
            return

        # Signal the background loop to exit, then wait briefly.
        self.stop_event.set()
        self.is_monitoring = False

        thread = self.monitor_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2)

        self.monitor_thread = None
        self._set_running_state(False)
        self._set_message("Monitoring stopped. Audit logs were kept.", COLOR_STOPPED)

    def _set_running_state(self, running):
        if running:
            self.status_label.configure(text="● Monitoring", text_color=COLOR_SAFE)
            self.start_button.configure(state="disabled")
            self.stop_button.configure(state="normal")
            self.browse_button.configure(state="disabled")
            self.interval_entry.configure(state="disabled")
        else:
            self.status_label.configure(text="● Stopped", text_color=COLOR_STOPPED)
            self.start_button.configure(state="normal")
            self.stop_button.configure(state="disabled")
            self.browse_button.configure(state="normal")
            self.interval_entry.configure(state="normal")

    def _read_interval(self):
        raw_value = self.interval_entry.get().strip()
        try:
            seconds = int(raw_value)
        except ValueError:
            return False, "Monitoring interval must be a whole number of seconds."

        if seconds < MIN_INTERVAL_SECONDS or seconds > MAX_INTERVAL_SECONDS:
            return (
                False,
                f"Monitoring interval must be between {MIN_INTERVAL_SECONDS} and {MAX_INTERVAL_SECONDS} seconds.",
            )

        return True, seconds

    # ------------------------------------------------------------------
    # Background monitoring loop (runs on a worker thread)
    # ------------------------------------------------------------------
    def _monitor_loop(self):
        """
        Repeat: scan folder -> detect changes -> schedule GUI updates -> wait.

        `stop_event.wait(timeout=...)` sleeps for the interval, but wakes
        immediately if the user clicks Stop Monitoring.
        """
        while not self.stop_event.is_set():
            try:
                events = self.file_monitor.detect_changes()
                file_count = len(self.file_monitor.baseline)
                if events:
                    # Hand events to the main thread so widgets stay safe.
                    self.after(0, self._process_events, events, file_count)
                else:
                    self.after(0, self._update_statistics, file_count)
            except MonitorError as error:
                self.after(0, self._handle_monitor_failure, str(error))
                break
            except Exception as error:
                self.after(0, self._handle_monitor_failure, f"Unexpected monitoring error: {error}")
                break

            self.stop_event.wait(timeout=self.interval_seconds)

    def _handle_monitor_failure(self, error_text):
        """Called on the main thread if the background loop cannot continue."""
        self.is_monitoring = False
        self.stop_event.set()
        self.monitor_thread = None
        self._set_running_state(False)
        self._set_message(error_text, COLOR_CRITICAL)
        audit_logger.log_message(f"MONITOR_ERROR | {error_text}")

    def _process_events(self, events, file_count):
        """Update the GUI, write audit logs, and optionally send emails."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        display_time = datetime.now().strftime("%H:%M:%S")

        for event in events:
            event_type = event["type"]
            file_name = event["file_name"]
            file_path = event["file_path"]

            if event_type == "FILE_CREATED":
                self.stat_created += 1
            elif event_type == "FILE_MODIFIED":
                self.stat_modified += 1
            elif event_type == "FILE_DELETED":
                self.stat_deleted += 1

            self._add_event_row(display_time, file_name, event_type)
            audit_logger.log_event(event_type, file_name, file_path)

            if self.email_enabled.get():
                settings = self._collect_email_settings()
                # Send in another short-lived thread so SMTP does not freeze the GUI.
                threading.Thread(
                    target=self._send_alert_safe,
                    args=(event_type, file_name, file_path, timestamp, settings),
                    daemon=True,
                ).start()

        self._update_statistics(file_count)

        last = events[-1]
        color = {
            "FILE_CREATED": COLOR_INFO,
            "FILE_MODIFIED": COLOR_WARNING,
            "FILE_DELETED": COLOR_CRITICAL,
        }.get(last["type"], COLOR_INFO)
        self._set_message(f"{last['type']}: {last['file_name']}", color)

    def _add_event_row(self, time_text, file_name, event_type):
        self.events_tree.insert(
            "",
            0,
            values=(time_text, file_name, event_type),
            tags=(event_type,),
        )

        # Keep the table from growing forever during a long session.
        rows = self.events_tree.get_children()
        if len(rows) > MAX_EVENT_ROWS:
            self.events_tree.delete(rows[-1])

    def _update_statistics(self, file_count):
        total = self.stat_created + self.stat_modified + self.stat_deleted
        self.files_label.configure(text=str(file_count))
        self.created_label.configure(text=str(self.stat_created))
        self.modified_label.configure(text=str(self.stat_modified))
        self.deleted_label.configure(text=str(self.stat_deleted))
        self.total_label.configure(text=str(total))

    def _clear_events_table(self):
        """Clear the on-screen table only. The audit.log file is not deleted."""
        for row in self.events_tree.get_children():
            self.events_tree.delete(row)
        self._set_message("On-screen events cleared. Audit log file was not deleted.", COLOR_INFO)

    # ------------------------------------------------------------------
    # Audit log viewer
    # ------------------------------------------------------------------
    def _open_audit_log_window(self):
        window = ctk.CTkToplevel(self)
        window.title("Audit Logs")
        window.geometry("780x480")
        window.transient(self)

        ctk.CTkLabel(
            window,
            text="Recent entries from logs/audit.log (persistent between restarts)",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).pack(anchor="w", padx=16, pady=(16, 8))

        textbox = ctk.CTkTextbox(window, wrap="none")
        textbox.pack(fill="both", expand=True, padx=16, pady=8)

        lines = audit_logger.read_recent_logs()
        if lines:
            textbox.insert("1.0", "\n".join(lines))
        else:
            textbox.insert("1.0", "No audit events recorded yet.")
        textbox.configure(state="disabled")

        button_row = ctk.CTkFrame(window, fg_color="transparent")
        button_row.pack(fill="x", padx=16, pady=(4, 16))

        def refresh_view():
            textbox.configure(state="normal")
            textbox.delete("1.0", "end")
            latest = audit_logger.read_recent_logs()
            textbox.insert("1.0", "\n".join(latest) if latest else "No audit events recorded yet.")
            textbox.configure(state="disabled")

        def clear_display_only():
            textbox.configure(state="normal")
            textbox.delete("1.0", "end")
            textbox.insert("1.0", "Display cleared. The audit.log file was not deleted.")
            textbox.configure(state="disabled")

        def clear_log_file():
            confirmed = messagebox.askyesno(
                "Clear audit log file",
                "This will erase logs/audit.log. This cannot be undone. Continue?",
            )
            if not confirmed:
                return
            try:
                audit_logger.clear_audit_log_file()
                refresh_view()
                self._set_message("Audit log file was cleared.", COLOR_WARNING)
            except OSError as error:
                messagebox.showerror("Error", f"Could not clear the audit log: {error}")

        ctk.CTkButton(button_row, text="Refresh", width=120, command=refresh_view).pack(
            side="left"
        )
        ctk.CTkButton(
            button_row, text="Clear Display", width=140, command=clear_display_only
        ).pack(side="left", padx=8)
        ctk.CTkButton(
            button_row,
            text="Clear Audit Log File",
            width=180,
            fg_color=COLOR_CRITICAL,
            hover_color="#c0392b",
            command=clear_log_file,
        ).pack(side="left")
        ctk.CTkButton(button_row, text="Close", width=100, command=window.destroy).pack(
            side="right"
        )

    # ------------------------------------------------------------------
    # Email
    # ------------------------------------------------------------------
    def _load_email_fields_from_env(self):
        """Pre-fill boxes from environment variables. Password stays hidden."""
        settings = email_alert.load_email_settings_from_env()
        if settings["sender"]:
            self.sender_entry.insert(0, settings["sender"])
        if settings["receiver"]:
            self.receiver_entry.insert(0, settings["receiver"])
        if settings["smtp_server"]:
            self.smtp_entry.delete(0, "end")
            self.smtp_entry.insert(0, settings["smtp_server"])
        self.port_entry.delete(0, "end")
        self.port_entry.insert(0, str(settings["smtp_port"]))
        if settings["password"]:
            self.password_entry.insert(0, settings["password"])

    def _collect_email_settings(self):
        """Read current GUI fields. Values stay in memory only."""
        port_text = self.port_entry.get().strip()
        try:
            port = int(port_text)
        except ValueError:
            port = port_text

        return {
            "sender": self.sender_entry.get().strip(),
            "password": email_alert.clean_app_password(self.password_entry.get()),
            "receiver": self.receiver_entry.get().strip(),
            "smtp_server": self.smtp_entry.get().strip(),
            "smtp_port": port,
        }

    def _on_email_toggle(self):
        if self.email_enabled.get():
            ok, error_text = email_alert.validate_email_settings(self._collect_email_settings())
            if not ok:
                self._set_email_status(
                    f"Email alerts enabled, but configuration is incomplete: {error_text}",
                    COLOR_WARNING,
                )
            else:
                self._set_email_status(
                    "Email alerts enabled. Click Send Test Email, then check the receiver inbox and Spam.",
                    COLOR_INFO,
                )
        else:
            self._set_email_status("Email alerts disabled.", COLOR_INFO)

    def _send_alert_safe(self, event_type, file_name, file_path, timestamp, settings):
        """Runs on a worker thread. Failures must not stop monitoring."""
        try:
            email_alert.send_change_alert(
                event_type, file_name, file_path, timestamp, settings
            )
            audit_logger.log_message(f"EMAIL_SENT | {event_type} | {file_name}")
            self.after(
                0,
                self._set_email_status,
                "Email sent using Gmail SMTP.",
                COLOR_SAFE,
            )
        except email_alert.EmailAlertError as error:
            audit_logger.log_message(f"EMAIL_FAILED | {event_type} | {file_name} | {error}")
            self.after(0, self._set_email_status, f"Email alert failed: {error}", COLOR_CRITICAL)
        except Exception as error:
            audit_logger.log_message(f"EMAIL_FAILED | {event_type} | {file_name} | unexpected error")
            self.after(
                0,
                self._set_email_status,
                f"Email alert failed: {error}",
                COLOR_CRITICAL,
            )

    def _send_test_email(self):
        settings = self._collect_email_settings()
        ok, error_text = email_alert.validate_email_settings(settings)
        if not ok:
            self._set_email_status(f"Failed to send test email. {error_text}", COLOR_CRITICAL)
            return

        self.test_email_button.configure(state="disabled", text="Sending...")
        self._set_email_status("Sending test email...", COLOR_INFO)

        def worker():
            try:
                email_alert.send_test_email(settings)
                audit_logger.log_message("EMAIL_SENT | TEST_EMAIL")
                self.after(
                    0,
                    self._test_email_finished,
                    True,
                    "Test email sent successfully. Check the receiver inbox and Spam.",
                )
            except email_alert.EmailAlertError as error:
                audit_logger.log_message(f"EMAIL_FAILED | TEST_EMAIL | {error}")
                self.after(0, self._test_email_finished, False, f"Failed to send test email. {error}")
            except Exception:
                audit_logger.log_message("EMAIL_FAILED | TEST_EMAIL | unexpected error")
                self.after(
                    0,
                    self._test_email_finished,
                    False,
                    "Failed to send test email.",
                )

        threading.Thread(target=worker, daemon=True).start()

    def _test_email_finished(self, success, message):
        self.test_email_button.configure(state="normal", text="Send Test Email")
        color = COLOR_SAFE if success else COLOR_CRITICAL
        self._set_email_status(message, color)
        self._set_message(message, color)

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------
    def _set_message(self, text, color):
        self.message_label.configure(text=text, text_color=color)

    def _set_email_status(self, text, color):
        self.email_status_label.configure(text=f"Email status: {text}", text_color=color)

    def _on_close(self):
        self.stop_event.set()
        self.is_monitoring = False
        thread = self.monitor_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2)
        self.destroy()


def main():
    app = FileIntegrityApp()
    app.mainloop()


if __name__ == "__main__":
    main()
