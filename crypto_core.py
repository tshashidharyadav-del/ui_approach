"""Core cryptographic primitives for the desktop password manager.

Uses Argon2id for key derivation (via argon2-cffi) and AES-256-GCM for
authenticated encryption (via cryptography). Never stores the master password.
"""

from __future__ import annotations

import json
import secrets
import string
from dataclasses import asdict, dataclass
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
VERIFIER_PLAINTEXT = b"vault-verifier-ok-v1"
VERIFIER_AAD = b"vault-meta:verifier:v1"

AMBIGUOUS_CHARS = set("lI1O0|`'\"")


@dataclass(frozen=True)
class KDFParams:
    """Parameters stored alongside the random salt so vaults stay portable."""

    algorithm: str = "argon2id"
    time_cost: int = 3
    memory_cost: int = 65536  # 64 MiB
    parallelism: int = 2
    hash_len: int = KEY_SIZE

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    @classmethod
    def from_json(cls, raw: str) -> "KDFParams":
        data = json.loads(raw)
        if data.get("algorithm") != "argon2id":
            raise ValueError(f"Unsupported KDF algorithm: {data.get('algorithm')!r}")
        params = cls(
            algorithm="argon2id",
            time_cost=int(data["time_cost"]),
            memory_cost=int(data["memory_cost"]),
            parallelism=int(data["parallelism"]),
            hash_len=int(data["hash_len"]),
        )
        if params.time_cost < 1 or params.memory_cost < 8 or params.parallelism < 1:
            raise ValueError("Invalid Argon2id parameters.")
        if params.hash_len != KEY_SIZE:
            raise ValueError(f"Unsupported key length: {params.hash_len}")
        return params


class DecryptionError(Exception):
    """Raised when decryption fails due to a wrong key or tampered data."""


def generate_salt(length: int = SALT_SIZE) -> bytes:
    """Generate a cryptographically secure random salt."""
    if length < 16:
        raise ValueError("Salt length must be at least 16 bytes.")
    return secrets.token_bytes(length)


def derive_key(
    master_password: str,
    salt: bytes,
    params: KDFParams | None = None,
) -> bytearray:
    """Derive a 256-bit key from a master password and random salt via Argon2id.

    Returns a mutable bytearray so callers can overwrite it in memory on lock.
    """
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Master password cannot be empty.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 16:
        raise ValueError("Salt must be at least 16 bytes.")

    cfg = params or KDFParams()
    raw = hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=bytes(salt),
        time_cost=cfg.time_cost,
        memory_cost=cfg.memory_cost,
        parallelism=cfg.parallelism,
        hash_len=cfg.hash_len,
        type=Type.ID,
    )
    return bytearray(raw)


def zero_bytes(buf: bytearray | None) -> None:
    """Best-effort in-place overwrite of a mutable key buffer."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def encrypt_bytes(
    key: bytes | bytearray,
    plaintext: bytes,
    associated_data: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Encrypt bytes with AES-256-GCM using a fresh 96-bit random nonce.

    Returns (nonce, ciphertext_with_tag).
    """
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-256-GCM requires a {KEY_SIZE}-byte key.")
    nonce = secrets.token_bytes(NONCE_SIZE)
    aesgcm = AESGCM(bytes(key))
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
    return nonce, ciphertext


def decrypt_bytes(
    key: bytes | bytearray,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: bytes | None = None,
) -> bytes:
    """Decrypt bytes with AES-256-GCM, raising DecryptionError on failure."""
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-256-GCM requires a {KEY_SIZE}-byte key.")
    if len(nonce) != NONCE_SIZE:
        raise DecryptionError("Invalid nonce length.")
    aesgcm = AESGCM(bytes(key))
    try:
        return aesgcm.decrypt(nonce, ciphertext, associated_data)
    except InvalidTag as exc:
        raise DecryptionError("Wrong master password or corrupted vault data.") from exc


def encrypt_payload(
    key: bytes | bytearray,
    payload: dict[str, Any],
    associated_data: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Serialize a JSON payload and encrypt it with AES-256-GCM."""
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return encrypt_bytes(key, encoded, associated_data=associated_data)


def decrypt_payload(
    key: bytes | bytearray,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: bytes | None = None,
) -> dict[str, Any]:
    """Decrypt an AES-256-GCM payload and decode its JSON object."""
    raw = decrypt_bytes(key, nonce, ciphertext, associated_data=associated_data)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecryptionError("Decrypted payload is not valid JSON.") from exc
    if not isinstance(data, dict):
        raise DecryptionError("Decrypted payload has unexpected structure.")
    return data


def create_verifier(key: bytes | bytearray) -> tuple[bytes, bytes]:
    """Create an encrypted verifier token to validate the master password on unlock."""
    return encrypt_bytes(key, VERIFIER_PLAINTEXT, associated_data=VERIFIER_AAD)


def verify_key(
    key: bytes | bytearray,
    nonce: bytes,
    ciphertext: bytes,
) -> bool:
    """Return True if key decrypts the stored vault verifier."""
    try:
        plain = decrypt_bytes(key, nonce, ciphertext, associated_data=VERIFIER_AAD)
    except DecryptionError:
        return False
    return secrets.compare_digest(plain, VERIFIER_PLAINTEXT)


def generate_password(
    length: int = 20,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a strong random password using Python's secrets module."""
    if not isinstance(length, int) or isinstance(length, bool) or length < 8 or length > 128:
        raise ValueError("Password length must be an integer between 8 and 128.")

    symbol_pool = "!@#$%^&*()-_=+[]{}|;:,.<>?"
    pools: list[str] = []
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(symbol_pool)

    if exclude_ambiguous:
        pools = ["".join(ch for ch in pool if ch not in AMBIGUOUS_CHARS) for pool in pools]
        pools = [pool for pool in pools if pool]

    if not pools:
        raise ValueError("Select at least one character type for password generation.")
    if length < len(pools):
        raise ValueError("Password length is too short for the selected character types.")

    alphabet = "".join(pools)
    # Guarantee at least one character from each enabled pool
    chars = [secrets.choice(pool) for pool in pools]
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))

    # Cryptographically secure Fisher-Yates shuffle
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars)


def estimate_strength(password: str) -> tuple[str, float]:
    """Return a rough human-readable strength label and 0..1 score."""
    if not password:
        return "Empty", 0.0

    pool_size = 0
    if any(ch in string.ascii_lowercase for ch in password):
        pool_size += 26
    if any(ch in string.ascii_uppercase for ch in password):
        pool_size += 26
    if any(ch in string.digits for ch in password):
        pool_size += 10
    if any(ch not in string.ascii_letters + string.digits for ch in password):
        pool_size += 32

    if pool_size == 0:
        return "Weak", 0.1

    import math

    entropy_bits = len(password) * math.log2(pool_size)
    if entropy_bits < 40:
        return "Weak", min(0.25, entropy_bits / 120)
    if entropy_bits < 60:
        return "Fair", 0.45
    if entropy_bits < 85:
        return "Strong", 0.75
    return "Very strong", 1.0
