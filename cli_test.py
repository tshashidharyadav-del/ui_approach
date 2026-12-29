"""Stage 1 & 2 command-line verification script.

Demonstrates:
1. Generating a password using Python's secrets module.
2. Deriving a key with Argon2id + random salt.
3. Encrypting and decrypting a sample entry with AES-256-GCM.
4. Confirming a wrong master password fails decryption.
5. Persisting an encrypted entry in SQLite and checking no plaintext leaks.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from crypto_core import (
    DecryptionError,
    KDFParams,
    decrypt_payload,
    derive_key,
    encrypt_payload,
    generate_password,
    generate_salt,
    zero_bytes,
)
from storage import VaultStorage


def main() -> int:
    print("== Stage 1: Core Security Logic ==")
    master_password = "correct-horse-battery-staple!"
    wrong_password = "incorrect-horse-battery-staple!"
    salt = generate_salt()
    params = KDFParams()

    sample_password = generate_password(length=24)
    sample_entry = {
        "service": "ExampleCloud",
        "username": "alice@example.com",
        "password": sample_password,
    }
    print(f"Generated password ({len(sample_password)} chars): {sample_password}")

    key = derive_key(master_password, salt, params)
    nonce, ciphertext = encrypt_payload(key, sample_entry, associated_data=b"cli-test")
    recovered = decrypt_payload(key, nonce, ciphertext, associated_data=b"cli-test")
    assert recovered == sample_entry, "Decrypted entry does not match original!"
    print("OK: Encrypt/decrypt roundtrip succeeded with Argon2id + AES-256-GCM.")

    wrong_key = derive_key(wrong_password, salt, params)
    try:
        decrypt_payload(wrong_key, nonce, ciphertext, associated_data=b"cli-test")
    except DecryptionError:
        print("OK: Wrong master password was rejected.")
    else:
        print("FAIL: Wrong master password unexpectedly decrypted the entry!", file=sys.stderr)
        return 1
    finally:
        zero_bytes(key)
        zero_bytes(wrong_key)

    print("\n== Stage 2: SQLite Encrypted Storage ==")
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "test_vault.db"
        vault = VaultStorage(db_file)
        vault.create_vault(master_password)
        created = vault.create_entry("GitHub", "alice", sample_password, notes="Work account")
        vault.lock()

        # Reopen database from scratch to simulate restart
        reopened = VaultStorage(db_file)
        assert not reopened.unlock(wrong_password), "Wrong password must fail unlock!"
        assert reopened.unlock(master_password), "Correct password must unlock!"
        entries = reopened.list_entries()
        assert len(entries) == 1 and entries[0].password == sample_password
        assert entries[0].id == created.id

        # Ensure zero plaintext leaks inside the SQLite file
        raw_bytes = db_file.read_bytes()
        for secret_val in (master_password, sample_password, "GitHub", "Work account"):
            assert secret_val.encode("utf-8") not in raw_bytes, f"Plaintext leak: {secret_val}"
        print("OK: Entry survived restart and no plaintext secrets appeared in vault.db.")

    print("\nAll CLI checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
