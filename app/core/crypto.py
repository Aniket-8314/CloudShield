import base64
import hashlib
import os
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import String
from sqlalchemy.types import TypeDecorator

from app.core.security import SECRET_KEY

ENC_PREFIX = "enc:v1:"


def _derive_fernet_key() -> bytes:
    """Return a valid 32-byte urlsafe base64 Fernet key.

    Prefers the dedicated ``ENCRYPTION_KEY`` env var; otherwise derives a
    domain-separated key from ``SECRET_KEY`` so existing deployments work
    without downtime.
    """
    raw = (os.getenv("ENCRYPTION_KEY") or "").strip()
    if raw:
        try:
            Fernet(raw.encode("utf-8"))
            return raw.encode("utf-8")
        except (ValueError, TypeError):
            digest = hashlib.sha256(raw.encode("utf-8")).digest()
            return base64.urlsafe_b64encode(digest)
    digest = hashlib.sha256(f"cloudshield-db-enc-v1:{SECRET_KEY}".encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def _get_fernet() -> Fernet:
    return Fernet(_derive_fernet_key())


def encrypt_secret(value: Optional[str]) -> Optional[str]:
    """Encrypt *value* with Fernet (authenticated AES-128-CBC + HMAC-SHA256)."""
    if value is None or value == "":
        return value
    if value.startswith(ENC_PREFIX):
        return value
    token = _get_fernet().encrypt(value.encode("utf-8")).decode("ascii")
    return f"{ENC_PREFIX}{token}"


def decrypt_secret(value: Optional[str]) -> Optional[str]:
    """Decrypt an ``enc:v1:`` value; passes legacy plaintext rows through cleanly."""
    if value is None or value == "":
        return value
    if not value.startswith(ENC_PREFIX):
        return value
    token = value[len(ENC_PREFIX) :].encode("ascii")
    try:
        return _get_fernet().decrypt(token).decode("utf-8")
    except InvalidToken:
        # Avoid crashing read paths if ENCRYPTION_KEY is mid-rotation
        return value


class EncryptedString(TypeDecorator):
    """SQLAlchemy column type that transparently encrypts sensitive strings at rest."""

    impl = String
    cache_ok = True

    def process_bind_param(self, value: Optional[str], dialect) -> Optional[str]:
        return encrypt_secret(value)

    def process_result_value(self, value: Optional[str], dialect) -> Optional[str]:
        return decrypt_secret(value)
