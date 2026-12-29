"""CustomTkinter desktop GUI for the local encrypted password manager.

Includes:
- First-run vault creation and master-password unlock screen
- Searchable service list
- Add/Edit form with masked passwords by default and a secrets-based generator
- Copy-to-clipboard buttons with automatic 30-second clipboard clearing
- Inactivity auto-lock that wipes the key and decrypted entries from memory
"""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import messagebox

import customtkinter as ctk

from crypto_core import DecryptionError, estimate_strength, generate_password
from storage import DEFAULT_DB_PATH, EntryNotFoundError, VaultEntry, VaultError, VaultStorage

AUTO_LOCK_SECONDS = 300  # 5 minutes of inactivity
CLIPBOARD_CLEAR_SECONDS = 30  # Clear copied secrets after 30 seconds
MASK_CHAR = "•"


class PasswordManagerApp(ctk.CTk):
    """Main desktop application window."""

    def __init__(
        self,
        db_path: Path = DEFAULT_DB_PATH,
        auto_lock_seconds: int = AUTO_LOCK_SECONDS,
        clipboard_clear_seconds: int = CLIPBOARD_CLEAR_SECONDS,
    ) -> None:
        super().__init__()

        ctk.set_appearance_mode("system")
        ctk.set_default_color_theme("blue")

        self.title("Vault — Local Password Manager")
        self.geometry("980x640")
        self.minsize(820, 520)

        self.vault = VaultStorage(db_path=db_path)
        self.auto_lock_seconds = max(10, int(auto_lock_seconds))
        self.clipboard_clear_seconds = max(5, int(clipboard_clear_seconds))

        # Runtime state (cleared on lock)
        self._entries: list[VaultEntry] = []
        self._selected_entry_id: int | None = None
        self._is_creating_new = False
        self._show_form_password = False
        self._show_unlock_password = False

        # Security timers
        self._idle_remaining = self.auto_lock_seconds
        self._idle_after_id: str | None = None
        self._clipboard_after_id: str | None = None
        self._clipboard_countdown_id: str | None = None
        self._clipboard_remaining = 0
        self._last_copied_secret: str | None = None

        # Active container frame
        self._current_frame: ctk.CTkFrame | None = None

        # Bind activity events for auto-lock reset
        for event in ("<Key>", "<ButtonPress>", "<Motion>", "<MouseWheel>"):
            self.bind_all(event, self._on_user_activity, add="+")

        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._show_unlock_screen()

    # ------------------------------------------------------------------
    # Screen management & lifecycle
    # ------------------------------------------------------------------
    def _clear_current_frame(self) -> None:
        if self._current_frame is not None:
            self._current_frame.destroy()
            self._current_frame = None

    def _on_user_activity(self, _event: tk.Event | None = None) -> None:
        if self.vault.is_unlocked:
            self._idle_remaining = self.auto_lock_seconds

    def _start_idle_timer(self) -> None:
        self._stop_idle_timer()
        self._idle_remaining = self.auto_lock_seconds
        self._tick_idle_timer()

    def _stop_idle_timer(self) -> None:
        if self._idle_after_id is not None:
            self.after_cancel(self._idle_after_id)
            self._idle_after_id = None

    def _tick_idle_timer(self) -> None:
        if not self.vault.is_unlocked:
            return
        if hasattr(self, "_lock_timer_label") and self._lock_timer_label.winfo_exists():
            mins, secs = divmod(self._idle_remaining, 60)
            self._lock_timer_label.configure(text=f"Auto-lock: {mins:02d}:{secs:02d}")
        if self._idle_remaining <= 0:
            self._lock_vault(reason="Locked automatically after inactivity.")
            return
        self._idle_remaining -= 1
        self._idle_after_id = self.after(1000, self._tick_idle_timer)

    def _lock_vault(self, reason: str | None = None) -> None:
        self._stop_idle_timer()
        self._clear_clipboard_if_ours()
        self.vault.lock()
        self._entries = []
        self._selected_entry_id = None
        self._is_creating_new = False
        self._show_form_password = False
        self._show_unlock_screen(status_message=reason)

    def _on_close(self) -> None:
        self._stop_idle_timer()
        self._clear_clipboard_if_ours()
        self.vault.lock()
        self._entries = []
        self.destroy()

    # ------------------------------------------------------------------
    # Clipboard handling with automatic clear
    # ------------------------------------------------------------------
    def _copy_secret(self, value: str, label: str = "Value", is_sensitive: bool = True) -> None:
        if not value:
            self._set_status(f"Nothing to copy for {label}.")
            return
        self.clipboard_clear()
        self.clipboard_append(value)
        self.update()  # Ensure clipboard survives immediate focus change on Windows

        if is_sensitive:
            self._last_copied_secret = value
            self._schedule_clipboard_clear(label)
        else:
            self._set_status(f"{label} copied to clipboard.")

    def _schedule_clipboard_clear(self, label: str) -> None:
        if self._clipboard_after_id is not None:
            self.after_cancel(self._clipboard_after_id)
        if self._clipboard_countdown_id is not None:
            self.after_cancel(self._clipboard_countdown_id)

        self._clipboard_remaining = self.clipboard_clear_seconds
        self._clipboard_after_id = self.after(
            self.clipboard_clear_seconds * 1000,
            self._clear_clipboard_if_ours,
        )
        self._tick_clipboard_status(label)

    def _tick_clipboard_status(self, label: str) -> None:
        if self._last_copied_secret is None or self._clipboard_remaining <= 0:
            return
        self._set_status(f"{label} copied — clearing clipboard in {self._clipboard_remaining}s")
        self._clipboard_remaining -= 1
        self._clipboard_countdown_id = self.after(
            1000, lambda: self._tick_clipboard_status(label)
        )

    def _clear_clipboard_if_ours(self) -> None:
        if self._clipboard_after_id is not None:
            self.after_cancel(self._clipboard_after_id)
            self._clipboard_after_id = None
        if self._clipboard_countdown_id is not None:
            self.after_cancel(self._clipboard_countdown_id)
            self._clipboard_countdown_id = None

        secret = self._last_copied_secret
        self._last_copied_secret = None
        if secret is None:
            return
        try:
            current = self.clipboard_get()
        except tk.TclError:
            current = None
        if current == secret:
            self.clipboard_clear()
            self.update()
            self._set_status("Clipboard cleared.")

    def _set_status(self, message: str) -> None:
        if hasattr(self, "_status_label") and self._status_label.winfo_exists():
            self._status_label.configure(text=message)

    # ------------------------------------------------------------------
    # Unlock / Create vault screen
    # ------------------------------------------------------------------
    def _show_unlock_screen(self, status_message: str | None = None) -> None:
        self._clear_current_frame()
        self._show_unlock_password = False

        exists = self.vault.exists()
        frame = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        frame.pack(fill="both", expand=True)
        self._current_frame = frame

        card = ctk.CTkFrame(frame, width=420, corner_radius=16)
        card.place(relx=0.5, rely=0.5, anchor="center")

        title_text = "Unlock Your Vault" if exists else "Create a New Vault"
        subtitle_text = (
            "Enter your master password to decrypt stored entries."
            if exists
            else "Choose a strong master password. It is never stored anywhere."
        )

        ctk.CTkLabel(card, text="🔐", font=ctk.CTkFont(size=36)).pack(pady=(28, 4))
        ctk.CTkLabel(card, text=title_text, font=ctk.CTkFont(size=22, weight="bold")).pack(
            padx=32, pady=(0, 6)
        )
        ctk.CTkLabel(
            card,
            text=subtitle_text,
            font=ctk.CTkFont(size=13),
            text_color=("gray40", "gray70"),
            wraplength=340,
            justify="center",
        ).pack(padx=32, pady=(0, 18))

        pw_row = ctk.CTkFrame(card, fg_color="transparent")
        pw_row.pack(fill="x", padx=32, pady=(0, 10))
        self._unlock_pw_entry = ctk.CTkEntry(
            pw_row,
            placeholder_text="Master password",
            show=MASK_CHAR,
            height=40,
            width=280,
        )
        self._unlock_pw_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self._unlock_pw_entry.bind("<Return>", lambda _e: self._handle_unlock_submit(exists))

        self._unlock_toggle_btn = ctk.CTkButton(
            pw_row,
            text="Show",
            width=64,
            height=40,
            fg_color="transparent",
            border_width=1,
            text_color=("gray10", "gray90"),
            command=self._toggle_unlock_password,
        )
        self._unlock_toggle_btn.pack(side="right")

        self._confirm_pw_entry: ctk.CTkEntry | None = None
        self._unlock_strength_bar: ctk.CTkProgressBar | None = None
        self._unlock_strength_label: ctk.CTkLabel | None = None

        if not exists:
            self._confirm_pw_entry = ctk.CTkEntry(
                card,
                placeholder_text="Confirm master password",
                show=MASK_CHAR,
                height=40,
            )
            self._confirm_pw_entry.pack(fill="x", padx=32, pady=(0, 10))
            self._confirm_pw_entry.bind("<Return>", lambda _e: self._handle_unlock_submit(exists))

            self._unlock_strength_bar = ctk.CTkProgressBar(card, height=8)
            self._unlock_strength_bar.set(0)
            self._unlock_strength_bar.pack(fill="x", padx=32, pady=(2, 4))

            self._unlock_strength_label = ctk.CTkLabel(
                card,
                text="Minimum 8 characters",
                font=ctk.CTkFont(size=12),
                text_color=("gray40", "gray70"),
                anchor="w",
            )
            self._unlock_strength_label.pack(fill="x", padx=32, pady=(0, 8))
            self._unlock_pw_entry.bind("<KeyRelease>", self._update_unlock_strength)

        self._unlock_error_label = ctk.CTkLabel(
            card,
            text=status_message or "",
            font=ctk.CTkFont(size=12),
            text_color=("#B91C1C", "#F87171") if not status_message else ("#1D4ED8", "#93C5FD"),
            wraplength=340,
        )
        self._unlock_error_label.pack(padx=32, pady=(0, 8))

        btn_text = "Unlock Vault" if exists else "Create Vault"
        ctk.CTkButton(
            card,
            text=btn_text,
            height=42,
            font=ctk.CTkFont(size=14, weight="bold"),
            command=lambda: self._handle_unlock_submit(exists),
        ).pack(fill="x", padx=32, pady=(0, 12))

        ctk.CTkLabel(
            card,
            text=f"Vault file: {self.vault.db_path}",
            font=ctk.CTkFont(size=11),
            text_color=("gray50", "gray60"),
            wraplength=340,
        ).pack(padx=32, pady=(0, 22))

        self.after(50, self._unlock_pw_entry.focus_set)

    def _toggle_unlock_password(self) -> None:
        self._show_unlock_password = not self._show_unlock_password
        mask = "" if self._show_unlock_password else MASK_CHAR
        self._unlock_pw_entry.configure(show=mask)
        if self._confirm_pw_entry is not None:
            self._confirm_pw_entry.configure(show=mask)
        self._unlock_toggle_btn.configure(text="Hide" if self._show_unlock_password else "Show")

    def _update_unlock_strength(self, _event: tk.Event | None = None) -> None:
        if self._unlock_strength_bar is None or self._unlock_strength_label is None:
            return
        pw = self._unlock_pw_entry.get()
        label, score = estimate_strength(pw)
        self._unlock_strength_bar.set(score)
        self._unlock_strength_label.configure(text=f"Strength: {label}")

    def _handle_unlock_submit(self, exists: bool) -> None:
        password = self._unlock_pw_entry.get()
        if not password:
            self._unlock_error_label.configure(
                text="Please enter your master password.",
                text_color=("#B91C1C", "#F87171"),
            )
            return

        try:
            if not exists:
                confirm = self._confirm_pw_entry.get() if self._confirm_pw_entry else ""
                if len(password) < 8:
                    self._unlock_error_label.configure(
                        text="Master password must be at least 8 characters long.",
                        text_color=("#B91C1C", "#F87171"),
                    )
                    return
                if password != confirm:
                    self._unlock_error_label.configure(
                        text="Passwords do not match.",
                        text_color=("#B91C1C", "#F87171"),
                    )
                    return
                self.vault.create_vault(password)
            else:
                ok = self.vault.unlock(password)
                if not ok:
                    self._unlock_error_label.configure(
                        text="Incorrect master password. Please try again.",
                        text_color=("#B91C1C", "#F87171"),
                    )
                    self._unlock_pw_entry.delete(0, "end")
                    return
        except (VaultError, ValueError, DecryptionError) as exc:
            self._unlock_error_label.configure(
                text=str(exc),
                text_color=("#B91C1C", "#F87171"),
            )
            return

        # Clear password widget content before switching views
        self._unlock_pw_entry.delete(0, "end")
        if self._confirm_pw_entry is not None:
            self._confirm_pw_entry.delete(0, "end")

        self._show_vault_screen()

    # ------------------------------------------------------------------
    # Main vault screen
    # ------------------------------------------------------------------
    def _show_vault_screen(self) -> None:
        self._clear_current_frame()
        self._reload_entries()

        frame = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        frame.pack(fill="both", expand=True)
        self._current_frame = frame

        # Top bar
        topbar = ctk.CTkFrame(frame, height=60, corner_radius=0)
        topbar.pack(fill="x", side="top")
        topbar.pack_propagate(False)

        ctk.CTkLabel(
            topbar,
            text="🔐 Vault",
            font=ctk.CTkFont(size=18, weight="bold"),
        ).pack(side="left", padx=(20, 16))

        self._search_var = tk.StringVar()
        self._search_var.trace_add("write", lambda *_: self._refresh_service_list())
        self._search_entry = ctk.CTkEntry(
            topbar,
            textvariable=self._search_var,
            placeholder_text="Search services or usernames...",
            height=34,
            width=300,
        )
        self._search_entry.pack(side="left", fill="x", expand=True, padx=(0, 16))

        self._lock_timer_label = ctk.CTkLabel(
            topbar,
            text="",
            font=ctk.CTkFont(size=12),
            text_color=("gray40", "gray70"),
        )
        self._lock_timer_label.pack(side="left", padx=(0, 12))

        ctk.CTkButton(
            topbar,
            text="+ Add Entry",
            height=34,
            command=self._open_new_entry_form,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            topbar,
            text="Lock",
            height=34,
            width=76,
            fg_color="transparent",
            border_width=1,
            text_color=("gray10", "gray90"),
            command=lambda: self._lock_vault("Vault locked."),
        ).pack(side="left", padx=(0, 16))

        # Content split
        body = ctk.CTkFrame(frame, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=16, pady=(12, 6))
        body.grid_columnconfigure(0, weight=1, minsize=290)
        body.grid_columnconfigure(1, weight=2, minsize=460)
        body.grid_rowconfigure(0, weight=1)

        # Left pane: searchable service list
        left = ctk.CTkFrame(body, corner_radius=12)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        left.grid_rowconfigure(1, weight=1)
        left.grid_columnconfigure(0, weight=1)

        self._count_label = ctk.CTkLabel(
            left,
            text="Entries (0)",
            font=ctk.CTkFont(size=13, weight="bold"),
            anchor="w",
        )
        self._count_label.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 6))

        self._list_scroll = ctk.CTkScrollableFrame(left, fg_color="transparent")
        self._list_scroll.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))

        # Right pane: detail / add-edit form
        self._editor_pane = ctk.CTkFrame(body, corner_radius=12)
        self._editor_pane.grid(row=0, column=1, sticky="nsew")

        # Bottom status bar
        statusbar = ctk.CTkFrame(frame, height=28, corner_radius=0, fg_color="transparent")
        statusbar.pack(fill="x", side="bottom", padx=18, pady=(0, 6))
        self._status_label = ctk.CTkLabel(
            statusbar,
            text=f"Unlocked. Passwords are encrypted with AES-256-GCM. Clipboard clears after {self.clipboard_clear_seconds}s.",
            font=ctk.CTkFont(size=11),
            text_color=("gray45", "gray65"),
            anchor="w",
        )
        self._status_label.pack(side="left", fill="x", expand=True)

        self._refresh_service_list()
        if self._entries:
            self._select_entry(self._entries[0].id)
        else:
            self._open_new_entry_form()

        self._start_idle_timer()

    def _reload_entries(self) -> None:
        try:
            self._entries = self.vault.list_entries()
        except (DecryptionError, VaultError) as exc:
            messagebox.showerror("Vault Error", f"Could not read vault entries: {exc}")
            self._lock_vault("Vault locked due to read error.")

    def _filtered_entries(self) -> list[VaultEntry]:
        needle = self._search_var.get().strip().lower() if hasattr(self, "_search_var") else ""
        if not needle:
            return self._entries
        return [
            entry
            for entry in self._entries
            if needle in entry.service.lower()
            or needle in entry.username.lower()
            or needle in entry.notes.lower()
        ]

    def _refresh_service_list(self) -> None:
        for widget in self._list_scroll.winfo_children():
            widget.destroy()

        items = self._filtered_entries()
        self._count_label.configure(text=f"Entries ({len(items)})")

        if not items:
            empty_msg = "No matching entries." if self._entries else "No saved passwords yet."
            ctk.CTkLabel(
                self._list_scroll,
                text=empty_msg,
                text_color=("gray45", "gray65"),
                font=ctk.CTkFont(size=13),
            ).pack(pady=30)
            return

        for entry in items:
            selected = entry.id == self._selected_entry_id and not self._is_creating_new
            btn = ctk.CTkButton(
                self._list_scroll,
                text=f"{entry.service}\n{entry.username or '(no username)'}",
                anchor="w",
                height=52,
                corner_radius=8,
                fg_color=("#2563EB", "#1D4ED8") if selected else ("gray88", "gray20"),
                hover_color=("#1D4ED8", "#2563EB") if selected else ("gray80", "gray28"),
                text_color="white" if selected else ("gray10", "gray90"),
                font=ctk.CTkFont(size=13),
                command=lambda eid=entry.id: self._select_entry(eid),
            )
            btn.pack(fill="x", pady=3, padx=2)

    def _select_entry(self, entry_id: int) -> None:
        match = next((e for e in self._entries if e.id == entry_id), None)
        if match is None:
            return
        self._selected_entry_id = entry_id
        self._is_creating_new = False
        self._show_form_password = False
        self._refresh_service_list()
        self._render_form(match)

    def _open_new_entry_form(self) -> None:
        self._selected_entry_id = None
        self._is_creating_new = True
        self._show_form_password = False
        self._refresh_service_list()
        self._render_form(None)

    def _render_form(self, entry: VaultEntry | None) -> None:
        for widget in self._editor_pane.winfo_children():
            widget.destroy()

        is_new = entry is None
        container = ctk.CTkScrollableFrame(self._editor_pane, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=20, pady=16)

        heading = "Add New Entry" if is_new else f"Edit: {entry.service}"
        ctk.CTkLabel(container, text=heading, font=ctk.CTkFont(size=20, weight="bold"), anchor="w").pack(
            fill="x", pady=(0, 14)
        )

        # Service
        ctk.CTkLabel(container, text="Service / Website", font=ctk.CTkFont(size=13, weight="bold"), anchor="w").pack(
            fill="x", pady=(0, 4)
        )
        self._service_entry = ctk.CTkEntry(container, placeholder_text="e.g., GitHub, Gmail", height=38)
        self._service_entry.pack(fill="x", pady=(0, 12))
        if entry:
            self._service_entry.insert(0, entry.service)

        # Username
        ctk.CTkLabel(container, text="Username / Email", font=ctk.CTkFont(size=13, weight="bold"), anchor="w").pack(
            fill="x", pady=(0, 4)
        )
        user_row = ctk.CTkFrame(container, fg_color="transparent")
        user_row.pack(fill="x", pady=(0, 12))
        self._username_entry = ctk.CTkEntry(user_row, placeholder_text="e.g., alice@example.com", height=38)
        self._username_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        if entry:
            self._username_entry.insert(0, entry.username)
        ctk.CTkButton(
            user_row,
            text="Copy",
            width=76,
            height=38,
            fg_color="transparent",
            border_width=1,
            text_color=("gray10", "gray90"),
            command=lambda: self._copy_secret(self._username_entry.get(), "Username", is_sensitive=False),
        ).pack(side="right")

        # Password (masked by default)
        ctk.CTkLabel(container, text="Password", font=ctk.CTkFont(size=13, weight="bold"), anchor="w").pack(
            fill="x", pady=(0, 4)
        )
        pw_row = ctk.CTkFrame(container, fg_color="transparent")
        pw_row.pack(fill="x", pady=(0, 6))
        self._password_entry = ctk.CTkEntry(
            pw_row,
            placeholder_text="Enter or generate a strong password",
            show=MASK_CHAR,
            height=38,
        )
        self._password_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        if entry:
            self._password_entry.insert(0, entry.password)

        self._form_toggle_btn = ctk.CTkButton(
            pw_row,
            text="Show",
            width=64,
            height=38,
            fg_color="transparent",
            border_width=1,
            text_color=("gray10", "gray90"),
            command=self._toggle_form_password,
        )
        self._form_toggle_btn.pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            pw_row,
            text="Copy",
            width=68,
            height=38,
            command=lambda: self._copy_secret(self._password_entry.get(), "Password", is_sensitive=True),
        ).pack(side="right")

        # Strength bar
        self._form_strength_bar = ctk.CTkProgressBar(container, height=7)
        self._form_strength_bar.pack(fill="x", pady=(2, 2))
        self._form_strength_label = ctk.CTkLabel(
            container,
            text="",
            font=ctk.CTkFont(size=11),
            text_color=("gray45", "gray65"),
            anchor="w",
        )
        self._form_strength_label.pack(fill="x", pady=(0, 10))
        self._password_entry.bind("<KeyRelease>", self._update_form_strength)
        self._update_form_strength()

        # Password generator controls
        gen_card = ctk.CTkFrame(container, corner_radius=10)
        gen_card.pack(fill="x", pady=(0, 14))
        gen_top = ctk.CTkFrame(gen_card, fg_color="transparent")
        gen_top.pack(fill="x", padx=12, pady=(10, 4))

        self._gen_len_var = tk.IntVar(value=20)
        self._gen_len_label = ctk.CTkLabel(
            gen_top,
            text="Length: 20",
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self._gen_len_label.pack(side="left")

        ctk.CTkButton(
            gen_top,
            text="Generate",
            width=104,
            height=30,
            command=self._handle_generate_password,
        ).pack(side="right")

        ctk.CTkSlider(
            gen_card,
            from_=10,
            to=48,
            number_of_steps=38,
            variable=self._gen_len_var,
            command=lambda val: self._gen_len_label.configure(text=f"Length: {int(round(val))}"),
        ).pack(fill="x", padx=12, pady=(2, 6))

        opts_row = ctk.CTkFrame(gen_card, fg_color="transparent")
        opts_row.pack(fill="x", padx=12, pady=(0, 10))
        self._gen_upper = tk.BooleanVar(value=True)
        self._gen_lower = tk.BooleanVar(value=True)
        self._gen_digits = tk.BooleanVar(value=True)
        self._gen_symbols = tk.BooleanVar(value=True)
        for text, var in (
            ("A-Z", self._gen_upper),
            ("a-z", self._gen_lower),
            ("0-9", self._gen_digits),
            ("!@#", self._gen_symbols),
        ):
            ctk.CTkCheckBox(opts_row, text=text, variable=var, width=68).pack(side="left", padx=(0, 6))

        # Notes
        ctk.CTkLabel(container, text="Notes (optional)", font=ctk.CTkFont(size=13, weight="bold"), anchor="w").pack(
            fill="x", pady=(0, 4)
        )
        self._notes_box = ctk.CTkTextbox(container, height=90)
        self._notes_box.pack(fill="x", pady=(0, 14))
        if entry and entry.notes:
            self._notes_box.insert("1.0", entry.notes)

        # Action buttons
        actions = ctk.CTkFrame(container, fg_color="transparent")
        actions.pack(fill="x", pady=(2, 4))

        ctk.CTkButton(
            actions,
            text="Save Entry" if is_new else "Save Changes",
            height=38,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._handle_save_entry,
        ).pack(side="left", padx=(0, 10))

        if entry is not None:
            ctk.CTkButton(
                actions,
                text="Delete",
                height=38,
                width=96,
                fg_color=("#DC2626", "#B91C1C"),
                hover_color=("#B91C1C", "#991B1B"),
                command=lambda eid=entry.id, svc=entry.service: self._handle_delete_entry(eid, svc),
            ).pack(side="right")

            ctk.CTkLabel(
                container,
                text=f"Updated: {entry.updated_at}",
                font=ctk.CTkFont(size=11),
                text_color=("gray50", "gray60"),
                anchor="w",
            ).pack(fill="x", pady=(10, 0))

    def _toggle_form_password(self) -> None:
        self._show_form_password = not self._show_form_password
        self._password_entry.configure(show="" if self._show_form_password else MASK_CHAR)
        self._form_toggle_btn.configure(text="Hide" if self._show_form_password else "Show")

    def _update_form_strength(self, _event: tk.Event | None = None) -> None:
        label, score = estimate_strength(self._password_entry.get())
        self._form_strength_bar.set(score)
        self._form_strength_label.configure(text=f"Strength: {label}")

    def _handle_generate_password(self) -> None:
        try:
            pwd = generate_password(
                length=int(round(self._gen_len_var.get())),
                use_upper=self._gen_upper.get(),
                use_lower=self._gen_lower.get(),
                use_digits=self._gen_digits.get(),
                use_symbols=self._gen_symbols.get(),
            )
        except ValueError as exc:
            messagebox.showwarning("Generator Options", str(exc))
            return

        self._password_entry.delete(0, "end")
        self._password_entry.insert(0, pwd)
        self._update_form_strength()
        self._set_status("Generated a new random password using secrets.")

    def _handle_save_entry(self) -> None:
        service = self._service_entry.get()
        username = self._username_entry.get()
        password = self._password_entry.get()
        notes = self._notes_box.get("1.0", "end").rstrip("\n")

        try:
            if self._is_creating_new or self._selected_entry_id is None:
                saved = self.vault.create_entry(service, username, password, notes)
                self._set_status(f"Added entry for {saved.service}.")
            else:
                saved = self.vault.update_entry(
                    self._selected_entry_id, service, username, password, notes
                )
                self._set_status(f"Updated entry for {saved.service}.")
        except (ValueError, VaultError, EntryNotFoundError) as exc:
            messagebox.showwarning("Could Not Save", str(exc))
            return

        self._reload_entries()
        self._select_entry(saved.id)

    def _handle_delete_entry(self, entry_id: int, service: str) -> None:
        confirmed = messagebox.askyesno(
            "Delete Entry",
            f"Permanently delete the saved entry for '{service}'?",
        )
        if not confirmed:
            return
        try:
            self.vault.delete_entry(entry_id)
        except (VaultError, EntryNotFoundError) as exc:
            messagebox.showerror("Delete Failed", str(exc))
            return

        self._reload_entries()
        self._selected_entry_id = None
        self._set_status(f"Deleted entry for {service}.")
        self._refresh_service_list()
        if self._entries:
            self._select_entry(self._entries[0].id)
        else:
            self._open_new_entry_form()
