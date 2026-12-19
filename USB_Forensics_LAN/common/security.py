"""Cryptographic helpers for API tokens, password hashing, and constant-time checks."""

from __future__ import annotations

import hashlib
import hmac
import secrets

_PBKDF2_ITERATIONS = 200_000
_SCHEME = "pbkdf2_sha256"


def generate_api_token(nbytes: int = 32) -> str:
    """Generate a high-entropy URL-safe API token for a forensic client."""
    return secrets.token_urlsafe(nbytes)


def generate_secret_key(nbytes: int = 32) -> str:
    """Generate a random hex secret key for Flask session signing."""
    return secrets.token_hex(nbytes)


def hash_secret(secret: str) -> str:
    """Hash a password or API token with PBKDF2-HMAC-SHA256 and a random salt."""
    if not secret:
        raise ValueError("Secret must not be empty.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        secret.encode("utf-8"),
        salt,
        _PBKDF2_ITERATIONS,
    )
    return f"{_SCHEME}${_PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_secret(secret: str, stored_hash: str) -> bool:
    """Verify a password or API token against a stored PBKDF2-HMAC-SHA256 hash."""
    if not secret or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 4:
        return False
    scheme, iter_str, salt_hex, expected_hex = parts
    if scheme != _SCHEME:
        return False
    try:
        iterations = int(iter_str)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
    except ValueError:
        return False

    actual = hashlib.pbkdf2_hmac(
        "sha256",
        secret.encode("utf-8"),
        salt,
        iterations,
    )
    return hmac.compare_digest(actual, expected)
