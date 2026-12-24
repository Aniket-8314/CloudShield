import hashlib
import hmac
import secrets
import time
from typing import Tuple


def generate_api_key() -> Tuple[str, str, str]:
    """Generate a new CloudShield API key.

    Returns ``(raw_key, key_prefix, key_hash)``. The raw key is shown once to
    the creator; only ``key_prefix`` and ``key_hash`` are persisted.
    """
    raw_token = secrets.token_urlsafe(32)
    raw_key = f"cs_live_{raw_token}"
    key_prefix = raw_key[:16]
    key_hash = hash_api_key(raw_key)
    return raw_key, key_prefix, key_hash


def hash_api_key(raw_key: str) -> str:
    """Return SHA-256 hex digest of an API key for constant-time lookup."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def verify_api_key_hash(raw_key: str, expected_hash: str) -> bool:
    """Compare raw API key against stored digest in constant time."""
    return hmac.compare_digest(hash_api_key(raw_key), expected_hash)


def sign_upstream_request(
    signing_secret: str,
    method: str,
    path: str,
    request_id: str = "",
    timestamp: int | None = None,
) -> Tuple[str, str]:
    """Compute ``(timestamp_str, signature)`` for gateway-to-origin auth.

    Backends verify ``HMAC-SHA256(signing_secret, f"{ts}.{method}.{path}.{rid}")``
    to prevent direct bypass or replay attacks.
    """
    ts = str(timestamp if timestamp is not None else int(time.time()))
    payload = f"{ts}.{method.upper()}.{path}.{request_id}".encode("utf-8")
    signature = hmac.new(
        signing_secret.encode("utf-8"), payload, hashlib.sha256
    ).hexdigest()
    return ts, signature


def verify_upstream_signature(
    signing_secret: str,
    method: str,
    path: str,
    request_id: str,
    timestamp: str,
    signature: str,
    max_age_seconds: int = 30,
) -> bool:
    """Verify an incoming CloudShield origin signature and timestamp window."""
    try:
        ts_int = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(int(time.time()) - ts_int) > max_age_seconds:
        return False
    _, expected = sign_upstream_request(
        signing_secret=signing_secret,
        method=method,
        path=path,
        request_id=request_id,
        timestamp=ts_int,
    )
    return hmac.compare_digest(expected, signature)
