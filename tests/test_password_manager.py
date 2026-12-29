"""Unit tests for password manager crypto core and encrypted SQLite storage."""

from __future__ import annotations

import string
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from crypto_core import (  # noqa: E402
    DecryptionError,
    KDFParams,
    create_verifier,
    decrypt_bytes,
    decrypt_payload,
    derive_key,
    encrypt_bytes,
    encrypt_payload,
    estimate_strength,
    generate_password,
    generate_salt,
    verify_key,
    zero_bytes,
)
from storage import EntryNotFoundError, VaultError, VaultLockedError, VaultStorage  # noqa: E402

# Faster Argon2id parameters strictly for unit tests (still Argon2id)
FAST_TEST_KDF = KDFParams(time_cost=1, memory_cost=8192, parallelism=1)


class CryptoCoreTests(unittest.TestCase):
    def test_derive_key_and_salt_uniqueness(self) -> None:
        salt_a = generate_salt()
        salt_b = generate_salt()
        self.assertEqual(len(salt_a), 16)
        self.assertNotEqual(salt_a, salt_b)

        k1 = derive_key("master-pass-123", salt_a, FAST_TEST_KDF)
        k2 = derive_key("master-pass-123", salt_a, FAST_TEST_KDF)
        k3 = derive_key("master-pass-123", salt_b, FAST_TEST_KDF)
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)
        zero_bytes(k1)
        self.assertEqual(bytes(k1), b"\x00" * 32)

    def test_derive_key_rejects_empty_password_or_short_salt(self) -> None:
        with self.assertRaises(ValueError):
            derive_key("", generate_salt(), FAST_TEST_KDF)
        with self.assertRaises(ValueError):
            derive_key("valid-pass", b"short", FAST_TEST_KDF)

    def test_encrypt_decrypt_roundtrip_and_wrong_password_fails(self) -> None:
        salt = generate_salt()
        key = derive_key("right-password", salt, FAST_TEST_KDF)
        wrong_key = derive_key("wrong-password", salt, FAST_TEST_KDF)

        payload = {"service": "Bank", "username": "alice", "password": "S3cr3t!Password"}
        nonce, ct = encrypt_payload(key, payload, associated_data=b"row-1")
        self.assertEqual(decrypt_payload(key, nonce, ct, associated_data=b"row-1"), payload)

        with self.assertRaises(DecryptionError):
            decrypt_payload(wrong_key, nonce, ct, associated_data=b"row-1")

        # Tampered AAD must fail
        with self.assertRaises(DecryptionError):
            decrypt_payload(key, nonce, ct, associated_data=b"row-2")

        # Tampered ciphertext must fail
        tampered = bytearray(ct)
        tampered[0] ^= 0xFF
        with self.assertRaises(DecryptionError):
            decrypt_payload(key, nonce, bytes(tampered), associated_data=b"row-1")

    def test_verifier(self) -> None:
        salt = generate_salt()
        good = derive_key("good-master-pass", salt, FAST_TEST_KDF)
        bad = derive_key("bad-master-pass", salt, FAST_TEST_KDF)
        nonce, ct = create_verifier(good)
        self.assertTrue(verify_key(good, nonce, ct))
        self.assertFalse(verify_key(bad, nonce, ct))

    def test_invalid_nonce_length_fails(self) -> None:
        key = derive_key("valid-pass", generate_salt(), FAST_TEST_KDF)
        _, ct = encrypt_bytes(key, b"hello")
        with self.assertRaises(DecryptionError):
            decrypt_bytes(key, b"1234", ct)

    def test_password_generator_classes_and_uniqueness(self) -> None:
        pw = generate_password(length=24, use_upper=True, use_lower=True, use_digits=True, use_symbols=True)
        self.assertEqual(len(pw), 24)
        self.assertTrue(any(c in string.ascii_uppercase for c in pw))
        self.assertTrue(any(c in string.ascii_lowercase for c in pw))
        self.assertTrue(any(c in string.digits for c in pw))
        self.assertTrue(any(c not in string.ascii_letters + string.digits for c in pw))

        samples = {generate_password(length=20) for _ in range(20)}
        self.assertEqual(len(samples), 20)

    def test_password_generator_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            generate_password(length=4)
        with self.assertRaises(ValueError):
            generate_password(length=16, use_upper=False, use_lower=False, use_digits=False, use_symbols=False)

    def test_strength_estimator(self) -> None:
        self.assertEqual(estimate_strength("")[0], "Empty")
        self.assertEqual(estimate_strength("abc")[0], "Weak")
        self.assertIn(estimate_strength(generate_password(24))[0], ("Strong", "Very strong"))


class VaultStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "vault.db"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_create_unlock_wrong_password_and_lock(self) -> None:
        vault = VaultStorage(self.db_path, kdf_params=FAST_TEST_KDF)
        self.assertFalse(vault.exists())

        with self.assertRaises(ValueError):
            vault.create_vault("short")

        vault.create_vault("super-secret-master")
        self.assertTrue(vault.exists())
        self.assertTrue(vault.is_unlocked)

        with self.assertRaises(VaultError):
            vault.create_vault("another-password")

        vault.lock()
        self.assertFalse(vault.is_unlocked)
        with self.assertRaises(VaultLockedError):
            vault.list_entries()

        self.assertFalse(vault.unlock("wrong-password"))
        self.assertFalse(vault.is_unlocked)
        self.assertTrue(vault.unlock("super-secret-master"))
        self.assertTrue(vault.is_unlocked)

    def test_crud_persistence_and_no_plaintext_in_db(self) -> None:
        master = "my-strong-master-pass"
        vault = VaultStorage(self.db_path, kdf_params=FAST_TEST_KDF)
        vault.create_vault(master)

        e1 = vault.create_entry("GitHub", "alice@example.com", "Gh!Pass#12345", notes="2FA enabled")
        e2 = vault.create_entry("Café Mail", "bob@café.org", "Ünîcødé$Pw99", notes="emoji 🔐")

        # Update e1
        updated = vault.update_entry(e1.id, "GitHub Work", "alice@corp.com", "NewGh!Pass#67890", notes="SSO")
        self.assertEqual(updated.service, "GitHub Work")
        self.assertEqual(updated.password, "NewGh!Pass#67890")
        vault.lock()

        # Simulate full process restart
        reopened = VaultStorage(self.db_path, kdf_params=FAST_TEST_KDF)
        self.assertTrue(reopened.unlock(master))
        all_entries = reopened.list_entries()
        self.assertEqual(len(all_entries), 2)
        self.assertEqual(reopened.get_entry(e1.id).password, "NewGh!Pass#67890")
        self.assertEqual(reopened.get_entry(e2.id).notes, "emoji 🔐")

        # Search
        matches = reopened.search_entries("café")
        self.assertEqual([m.id for m in matches], [e2.id])

        # Raw database bytes must not leak any plaintext secret or metadata
        raw_db = self.db_path.read_bytes()
        for sensitive in (
            master,
            "Gh!Pass#12345",
            "NewGh!Pass#67890",
            "Ünîcødé$Pw99",
            "GitHub Work",
            "alice@corp.com",
            "2FA enabled",
        ):
            self.assertNotIn(sensitive.encode("utf-8"), raw_db)

        # Delete
        reopened.delete_entry(e1.id)
        self.assertEqual(len(reopened.list_entries()), 1)
        with self.assertRaises(EntryNotFoundError):
            reopened.get_entry(e1.id)
        with self.assertRaises(EntryNotFoundError):
            reopened.delete_entry(e1.id)

    def test_row_swap_tampering_detected_by_aad(self) -> None:
        import sqlite3

        vault = VaultStorage(self.db_path, kdf_params=FAST_TEST_KDF)
        vault.create_vault("master-password-abc")
        e1 = vault.create_entry("ServiceOne", "u1", "pass1")
        e2 = vault.create_entry("ServiceTwo", "u2", "pass2")

        # Swap ciphertexts between rows 1 and 2 directly in SQLite
        conn = sqlite3.connect(self.db_path)
        try:
            with conn:
                r1 = conn.execute("SELECT nonce, ciphertext FROM entries WHERE id = ?", (e1.id,)).fetchone()
                r2 = conn.execute("SELECT nonce, ciphertext FROM entries WHERE id = ?", (e2.id,)).fetchone()
                conn.execute("UPDATE entries SET nonce = ?, ciphertext = ? WHERE id = ?", (r2[0], r2[1], e1.id))
                conn.execute("UPDATE entries SET nonce = ?, ciphertext = ? WHERE id = ?", (r1[0], r1[1], e2.id))
        finally:
            conn.close()

        with self.assertRaises(DecryptionError):
            vault.verify_integrity()

    def test_validation_errors(self) -> None:
        vault = VaultStorage(self.db_path, kdf_params=FAST_TEST_KDF)
        vault.create_vault("valid-master-pass")
        with self.assertRaises(ValueError):
            vault.create_entry("   ", "alice", "secret")
        with self.assertRaises(ValueError):
            vault.create_entry("Example", "alice", "")


if __name__ == "__main__":
    unittest.main()
