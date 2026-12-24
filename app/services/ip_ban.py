from fastapi import Request
from redis.exceptions import RedisError

from app.core.redis import redis_client

BAN_WINDOW_SECONDS = 60


def get_client_ip(request: Request) -> str:
    """Resolve caller IP (handles Render/Cloudflare X-Forwarded-For leftmost entry)."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _ban_key(workspace_id: int, ip: str) -> str:
    return f"ban:{workspace_id}:{ip}"


def _fail_key(workspace_id: int, ip: str) -> str:
    return f"ban_fails:{workspace_id}:{ip}"


def _index_key(workspace_id: int) -> str:
    return f"ban_idx:{workspace_id}"


def is_ip_banned(workspace_id: int, ip: str) -> bool:
    """Return True if *ip* is currently banned in *workspace_id*."""
    try:
        return bool(redis_client.get(_ban_key(workspace_id, ip)))
    except RedisError:
        return False


def record_ip_failure(
    workspace_id: int,
    ip: str,
    threshold: int = 15,
    ban_minutes: int = 15,
) -> tuple[bool, int]:
    """Increment failure count for *ip*; auto-ban when threshold reached."""
    if not ip or ip == "unknown":
        return False, 0
    try:
        fk = _fail_key(workspace_id, ip)
        count = int(redis_client.incr(fk))
        if count == 1:
            redis_client.expire(fk, BAN_WINDOW_SECONDS)
        if count >= threshold:
            ttl = max(60, ban_minutes * 60)
            redis_client.set(_ban_key(workspace_id, ip), str(count), ex=ttl)
            redis_client.sadd(_index_key(workspace_id), ip)
            redis_client.expire(_index_key(workspace_id), max(ttl, 3600))
            return True, count
        return False, count
    except (RedisError, ValueError, TypeError):
        return False, 0


def list_banned_ips(workspace_id: int) -> list[dict]:
    """List currently active banned IPs for *workspace_id* (pruning expired entries)."""
    idx = _index_key(workspace_id)
    active: list[dict] = []
    try:
        candidates = sorted(redis_client.smembers(idx) or [])
        for ip in candidates:
            val = redis_client.get(_ban_key(workspace_id, ip))
            if val is None:
                redis_client.srem(idx, ip)
                continue
            ttl = -1
            if hasattr(redis_client, "ttl"):
                try:
                    ttl = int(redis_client.ttl(_ban_key(workspace_id, ip)))
                except (RedisError, ValueError, TypeError):
                    ttl = -1
            active.append({"ip": ip, "failures": int(val) if str(val).isdigit() else 0, "ttl_seconds": ttl})
    except RedisError:
        return []
    return active


def unban_ip(workspace_id: int, ip: str) -> bool:
    """Manually unban *ip* in *workspace_id*."""
    try:
        redis_client.delete(_ban_key(workspace_id, ip), _fail_key(workspace_id, ip))
        redis_client.srem(_index_key(workspace_id), ip)
        return True
    except RedisError:
        return False
