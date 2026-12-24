import base64
import hashlib
import json
from typing import Optional

from redis.exceptions import RedisError

from app.core.redis import redis_client

MAX_CACHEABLE_BYTES = 256 * 1024  # 256 KB per cached response
INDEX_TTL_SECONDS = 3600


def build_cache_key(
    workspace_id: int,
    path: str,
    query_string: str,
    role: str,
    auth_header: Optional[str] = None,
) -> str:
    """Build a collision-safe Redis cache key isolated by workspace, role, and caller auth."""
    auth_digest = hashlib.sha256(auth_header.encode("utf-8")).hexdigest()[:16] if auth_header else "anon"
    raw = f"{path}|{query_string}|{role}|{auth_digest}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return f"cache:{workspace_id}:{digest}"


def _index_key(workspace_id: int) -> str:
    return f"cache_idx:{workspace_id}"


def get_cached_response(cache_key: str) -> Optional[dict]:
    """Return cached ``{status_code, content_type, body_bytes}`` or ``None``."""
    try:
        raw = redis_client.get(cache_key)
        if not raw:
            return None
        parsed = json.loads(raw)
        return {
            "status_code": int(parsed["status_code"]),
            "content_type": parsed.get("content_type", "application/json"),
            "body": base64.b64decode(parsed["body_b64"]),
        }
    except (RedisError, KeyError, ValueError, TypeError):
        return None


def set_cached_response(
    workspace_id: int,
    cache_key: str,
    status_code: int,
    content_type: str,
    body: bytes,
    ttl_seconds: int,
) -> bool:
    """Store a small 200 GET response in Redis with TTL."""
    if status_code != 200 or len(body) > MAX_CACHEABLE_BYTES:
        return False
    payload = json.dumps(
        {
            "status_code": status_code,
            "content_type": content_type or "application/octet-stream",
            "body_b64": base64.b64encode(body).decode("ascii"),
        }
    )
    try:
        redis_client.set(cache_key, payload, ex=ttl_seconds)
        redis_client.sadd(_index_key(workspace_id), cache_key)
        redis_client.expire(_index_key(workspace_id), max(INDEX_TTL_SECONDS, ttl_seconds))
        return True
    except RedisError:
        return False


def purge_workspace_cache(workspace_id: int) -> int:
    """Delete all cached GET responses for *workspace_id* and return count cleared."""
    idx = _index_key(workspace_id)
    try:
        keys = list(redis_client.smembers(idx) or [])
        if keys:
            redis_client.delete(*keys)
        redis_client.delete(idx)
        return len(keys)
    except RedisError:
        return 0
