from fastapi import HTTPException
from redis.exceptions import RedisError

from app.core.redis import redis_client

RATE_LIMIT = 10
WINDOW = 60


def check_rate_limit(user_id: int, workspace_id: int):
    """Enforce per-workspace rate limiting.

    * Redis key is namespaced by ``workspace_id``.
    * If Redis is unavailable we raise a 503 so the caller can return a Service
      Unavailable response.
    """
    key = f"rate_limit:{workspace_id}:user:{user_id}"

    try:
        count = redis_client.incr(key)
        if count == 1:
            redis_client.expire(key, WINDOW)
    except RedisError:
        raise HTTPException(status_code=503, detail="Rate limit service unavailable")

    if count > RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
