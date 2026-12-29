"""Entry point for the local desktop password manager."""

from __future__ import annotations

import argparse
from pathlib import Path

from gui import AUTO_LOCK_SECONDS, CLIPBOARD_CLEAR_SECONDS, PasswordManagerApp
from storage import DEFAULT_DB_PATH


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Local encrypted desktop password manager")
    parser.add_argument(
        "--db",
        type=Path,
        default=DEFAULT_DB_PATH,
        help=f"Path to vault SQLite database (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--auto-lock",
        type=int,
        default=AUTO_LOCK_SECONDS,
        help=f"Seconds of inactivity before auto-locking (default: {AUTO_LOCK_SECONDS})",
    )
    parser.add_argument(
        "--clipboard-clear",
        type=int,
        default=CLIPBOARD_CLEAR_SECONDS,
        help=f"Seconds before clearing copied passwords (default: {CLIPBOARD_CLEAR_SECONDS})",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    app = PasswordManagerApp(
        db_path=args.db,
        auto_lock_seconds=args.auto_lock,
        clipboard_clear_seconds=args.clipboard_clear,
    )
    app.mainloop()


if __name__ == "__main__":
    main()
