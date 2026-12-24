from fastapi import HTTPException
from redis.exceptions import RedisError

from app.core.redis import redis_client

RATE_LIMIT = 10
WINDOW = 60


def check_rate_limit(
    user_id: int,
    workspace_id: int | str = "global",
    limit: int = RATE_LIMIT,
    subject: str | None = None,
):
    """Enforce per-workspace rate limiting.

    * Redis key is namespaced by ``workspace_id``.
    * If Redis is unavailable we raise a 503 so the caller can return a Service
      Unavailable response.
    """
    actor = subject if subject is not None else f"user:{user_id}"
    key = f"rate_limit:{workspace_id}:{actor}"

    try:
        count = redis_client.incr(key)
        if count == 1:
            redis_client.expire(key, WINDOW)
    except RedisError:
        raise HTTPException(status_code=503, detail="Rate limit service unavailable")

    if count > limit:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
