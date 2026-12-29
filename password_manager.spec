# PyInstaller spec file for the local desktop password manager.
# Build with: pyinstaller password_manager.spec

from pathlib import Path
import sys

from PyInstaller.utils.hooks import collect_all

ctk_datas, ctk_binaries, ctk_hiddenimports = collect_all("customtkinter")

# Python 3.15 ships abi3t wheels (e.g., argon2-cffi-bindings, cryptography) that
# link against abi3t-compat/python3t.dll, which PyInstaller does not auto-detect yet.
extra_binaries = []
base_prefix = Path(sys.base_prefix)
for candidate in (
    base_prefix / "abi3t-compat" / "python3t.dll",
    base_prefix / "python3.dll",
):
    if candidate.is_file():
        extra_binaries.append((str(candidate), "."))

a = Analysis(
    ["main.py"],
    pathex=[],
    binaries=[*ctk_binaries, *extra_binaries],
    datas=ctk_datas,
    hiddenimports=[
        *ctk_hiddenimports,
        "argon2",
        "argon2.low_level",
        "_cffi_backend",
        "cryptography.hazmat.primitives.ciphers.aead",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="PasswordManagerVault",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
