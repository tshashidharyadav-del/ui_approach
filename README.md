# Local Desktop Password Manager

A local, offline desktop password manager built with Python, **Argon2id**, **AES-256-GCM**, **SQLite**, and **CustomTkinter**.

## Features
- **Stage 1 — Core security logic (`crypto_core.py`)**
  - Derives a 256-bit key from the master password using **Argon2id** (`argon2-cffi`) with a random 16-byte salt. The master password is never stored.
  - Password generator using Python's `secrets` module (never `random`) with configurable length and character classes.
  - Password strength estimator.
- **Stage 2 — Encrypted SQLite storage (`storage.py`)**
  - Stores a salted verifier token in `vault_meta` so wrong passwords fail immediately, even on an empty vault.
  - Encrypts each entry's full JSON payload (`service`, `username`, `password`, `notes`) with **AES-256-GCM**, a fresh 96-bit random nonce per save, and row-ID associated data (AAD) to detect row-swap tampering.
  - Full CRUD (`create_entry`, `get_entry`, `list_entries`, `search_entries`, `update_entry`, `delete_entry`).
- **Stage 3 — CustomTkinter GUI (`gui.py`)**
  - First-run vault creation & unlock screen.
  - Live searchable service list.
  - Add/Edit form with masked password fields by default, show/hide toggle, strength meter, and inline `Generate` button.
  - One-click copy buttons for username and password.
- **Stage 4 — Hardening & packaging**
  - Auto-lock after 5 minutes of inactivity (configurable via `--auto-lock`).
  - Automatic clipboard clearing after 30 seconds (configurable via `--clipboard-clear`) without clobbering unrelated clipboard contents copied later.
  - Clears pending secrets from clipboard and zeroes the derived key buffer on lock and window close.
  - Unit tests (`tests/test_password_manager.py`) and PyInstaller packaging (`password_manager.spec`, `build.ps1`).

## Setup & Usage

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Stage 1 & 2 CLI verification
python cli_test.py

# Run unit tests
python -m unittest discover -s tests -v

# Launch the GUI
python main.py
```

Optional CLI flags:
```powershell
python main.py --db C:\path\to\vault.db --auto-lock 180 --clipboard-clear 30
```

## Package with PyInstaller

```powershell
.\build.ps1
```
Output executable: `dist\PasswordManagerVault.exe`
