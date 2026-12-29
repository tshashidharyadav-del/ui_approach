"""Encrypted SQLite vault storage for the password manager.

All entry fields (service, username, password, notes) are serialized as JSON
and encrypted with AES-256-GCM using a per-entry random nonce and row-bound
associated data (AAD). No plaintext secrets or master password are stored.
"""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from crypto_core import (
    DecryptionError,
    KDFParams,
    create_verifier,
    decrypt_payload,
    derive_key,
    encrypt_payload,
    generate_salt,
    verify_key,
    zero_bytes,
)

DEFAULT_DB_PATH = Path.home() / ".local_vault" / "vault.db"


class VaultError(Exception):
    """Base error for vault operations."""


class VaultLockedError(VaultError):
    """Raised when an operation requires an unlocked vault."""


class EntryNotFoundError(VaultError):
    """Raised when an entry ID does not exist."""


@dataclass(frozen=True)
class VaultEntry:
    id: int
    service: str
    username: str
    password: str
    notes: str = ""
    created_at: str = ""
    updated_at: str = ""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _entry_aad(entry_id: int) -> bytes:
    return f"vault-entry:{entry_id}:v1".encode("ascii")


def _restrict_file_permissions(path: Path) -> None:
    """Best-effort restriction of vault file permissions to the current user."""
    try:
        if os.name == "posix":
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


class VaultStorage:
    """Manages an encrypted SQLite vault database."""

    def __init__(
        self,
        db_path: str | Path = DEFAULT_DB_PATH,
        kdf_params: KDFParams | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self._default_kdf_params = kdf_params or KDFParams()
        self._key: bytearray | None = None

    @property
    def is_unlocked(self) -> bool:
        return self._key is not None

    def exists(self) -> bool:
        """Return True if the database exists and has been initialized."""
        if not self.db_path.is_file():
            return False
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='vault_meta'"
                ).fetchone()
                if row is None:
                    return False
                meta = conn.execute("SELECT id FROM vault_meta WHERE id = 1").fetchone()
                return meta is not None
        except sqlite3.Error:
            return False

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self, conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS vault_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                salt BLOB NOT NULL,
                kdf_params TEXT NOT NULL,
                verifier_nonce BLOB NOT NULL,
                verifier_ciphertext BLOB NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )

    def _require_key(self) -> bytearray:
        if self._key is None:
            raise VaultLockedError("Vault is locked. Unlock it with your master password first.")
        return self._key

    def create_vault(self, master_password: str) -> None:
        """Initialize a brand-new vault protected by master_password and unlock it."""
        if not master_password or len(master_password) < 8:
            raise ValueError("Master password must be at least 8 characters long.")
        if self.exists():
            raise VaultError("Vault already exists. Unlock it instead.")

        salt = generate_salt()
        params = self._default_kdf_params
        key = derive_key(master_password, salt, params)
        verifier_nonce, verifier_ct = create_verifier(key)
        now = _utc_now()

        try:
            with self._connect() as conn:
                self._init_schema(conn)
                conn.execute(
                    """
                    INSERT INTO vault_meta
                        (id, salt, kdf_params, verifier_nonce, verifier_ciphertext, created_at)
                    VALUES (1, ?, ?, ?, ?, ?)
                    """,
                    (salt, params.to_json(), verifier_nonce, verifier_ct, now),
                )
            _restrict_file_permissions(self.db_path)
        except Exception:
            zero_bytes(key)
            raise

        self.lock()
        self._key = key

    def unlock(self, master_password: str) -> bool:
        """Attempt to unlock an existing vault. Returns True on success, False on wrong password."""
        if not self.exists():
            raise VaultError("Vault does not exist yet. Create a new vault first.")
        if not master_password:
            return False

        with self._connect() as conn:
            row = conn.execute(
                "SELECT salt, kdf_params, verifier_nonce, verifier_ciphertext FROM vault_meta WHERE id = 1"
            ).fetchone()
        if row is None:
            raise VaultError("Vault metadata is missing.")

        params = KDFParams.from_json(row["kdf_params"])
        key = derive_key(master_password, row["salt"], params)
        if not verify_key(key, row["verifier_nonce"], row["verifier_ciphertext"]):
            zero_bytes(key)
            return False

        self.lock()
        self._key = key
        return True

    def lock(self) -> None:
        """Lock the vault and wipe the derived key from memory."""
        if self._key is not None:
            zero_bytes(self._key)
            self._key = None

    def _validate_entry_fields(self, service: str, username: str, password: str) -> tuple[str, str, str]:
        svc = service.strip()
        usr = username.strip()
        if not svc:
            raise ValueError("Service name is required.")
        if not password:
            raise ValueError("Password is required.")
        return svc, usr, password

    def create_entry(
        self,
        service: str,
        username: str,
        password: str,
        notes: str = "",
    ) -> VaultEntry:
        """Encrypt and insert a new entry, returning the decrypted VaultEntry."""
        key = self._require_key()
        svc, usr, pwd = self._validate_entry_fields(service, username, password)
        now = _utc_now()
        payload = {
            "service": svc,
            "username": usr,
            "password": pwd,
            "notes": notes,
        }

        with self._connect() as conn:
            # Reserve row ID first so AAD can bind ciphertext strictly to this row ID.
            cursor = conn.execute(
                "INSERT INTO entries (nonce, ciphertext, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (b"", b"", now, now),
            )
            entry_id = int(cursor.lastrowid)
            nonce, ciphertext = encrypt_payload(key, payload, associated_data=_entry_aad(entry_id))
            conn.execute(
                "UPDATE entries SET nonce = ?, ciphertext = ? WHERE id = ?",
                (nonce, ciphertext, entry_id),
            )

        return VaultEntry(
            id=entry_id,
            service=svc,
            username=usr,
            password=pwd,
            notes=notes,
            created_at=now,
            updated_at=now,
        )

    def _row_to_entry(self, key: bytearray, row: sqlite3.Row) -> VaultEntry:
        entry_id = int(row["id"])
        data = decrypt_payload(
            key,
            row["nonce"],
            row["ciphertext"],
            associated_data=_entry_aad(entry_id),
        )
        return VaultEntry(
            id=entry_id,
            service=str(data.get("service", "")),
            username=str(data.get("username", "")),
            password=str(data.get("password", "")),
            notes=str(data.get("notes", "")),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def get_entry(self, entry_id: int) -> VaultEntry:
        """Decrypt and return a single entry by ID."""
        key = self._require_key()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, nonce, ciphertext, created_at, updated_at FROM entries WHERE id = ?",
                (entry_id,),
            ).fetchone()
        if row is None:
            raise EntryNotFoundError(f"Entry {entry_id} not found.")
        return self._row_to_entry(key, row)

    def list_entries(self) -> list[VaultEntry]:
        """Decrypt and return all vault entries sorted by service name."""
        key = self._require_key()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, nonce, ciphertext, created_at, updated_at FROM entries ORDER BY id ASC"
            ).fetchall()
        entries = [self._row_to_entry(key, row) for row in rows]
        entries.sort(key=lambda e: (e.service.lower(), e.username.lower(), e.id))
        return entries

    def search_entries(self, query: str) -> list[VaultEntry]:
        """Return entries whose service, username, or notes match query (case-insensitive)."""
        entries = self.list_entries()
        needle = query.strip().lower()
        if not needle:
            return entries
        return [
            entry
            for entry in entries
            if needle in entry.service.lower()
            or needle in entry.username.lower()
            or needle in entry.notes.lower()
        ]

    def update_entry(
        self,
        entry_id: int,
        service: str,
        username: str,
        password: str,
        notes: str = "",
    ) -> VaultEntry:
        """Re-encrypt and update an existing entry with a fresh random nonce."""
        key = self._require_key()
        svc, usr, pwd = self._validate_entry_fields(service, username, password)
        now = _utc_now()
        payload = {
            "service": svc,
            "username": usr,
            "password": pwd,
            "notes": notes,
        }
        nonce, ciphertext = encrypt_payload(key, payload, associated_data=_entry_aad(entry_id))

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT created_at FROM entries WHERE id = ?", (entry_id,)
            ).fetchone()
            if existing is None:
                raise EntryNotFoundError(f"Entry {entry_id} not found.")
            created_at = str(existing["created_at"])
            conn.execute(
                "UPDATE entries SET nonce = ?, ciphertext = ?, updated_at = ? WHERE id = ?",
                (nonce, ciphertext, now, entry_id),
            )

        return VaultEntry(
            id=entry_id,
            service=svc,
            username=usr,
            password=pwd,
            notes=notes,
            created_at=created_at,
            updated_at=now,
        )

    def delete_entry(self, entry_id: int) -> None:
        """Delete an entry by ID."""
        self._require_key()
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
            if cursor.rowcount == 0:
                raise EntryNotFoundError(f"Entry {entry_id} not found.")

    def verify_integrity(self) -> None:
        """Verify that every entry decrypts cleanly with the current key."""
        self.list_entries()
