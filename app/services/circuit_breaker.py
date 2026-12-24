import time
from redis.exceptions import RedisError

from app.core.redis import redis_client

FAILURE_THRESHOLD = 5
COOLDOWN_SECONDS = 30


def _keys(workspace_id: int) -> tuple[str, str, str]:
    return (
        f"cb:{workspace_id}:state",
        f"cb:{workspace_id}:failures",
        f"cb:{workspace_id}:opened_at",
    )


def get_circuit_status(workspace_id: int) -> dict:
    """Return current circuit breaker state for *workspace_id*."""
    state_key, fail_key, open_key = _keys(workspace_id)
    try:
        state = redis_client.get(state_key) or "CLOSED"
        failures = int(redis_client.get(fail_key) or 0)
        opened_at_raw = redis_client.get(open_key)
        opened_at = float(opened_at_raw) if opened_at_raw else None
    except (RedisError, ValueError, TypeError):
        return {
            "state": "CLOSED",
            "failures": 0,
            "threshold": FAILURE_THRESHOLD,
            "cooldown_seconds": COOLDOWN_SECONDS,
            "retry_after_seconds": 0,
        }

    retry_after = 0
    if state == "OPEN" and opened_at is not None:
        elapsed = time.time() - opened_at
        if elapsed >= COOLDOWN_SECONDS:
            state = "HALF_OPEN"
            try:
                redis_client.set(state_key, "HALF_OPEN", ex=COOLDOWN_SECONDS * 2)
            except RedisError:
                pass
        else:
            retry_after = max(1, int(COOLDOWN_SECONDS - elapsed))

    return {
        "state": state,
        "failures": failures,
        "threshold": FAILURE_THRESHOLD,
        "cooldown_seconds": COOLDOWN_SECONDS,
        "retry_after_seconds": retry_after,
    }


def allow_request(workspace_id: int) -> tuple[bool, str, int]:
    """Return ``(allowed, state, retry_after_seconds)``."""
    status = get_circuit_status(workspace_id)
    if status["state"] == "OPEN":
        return False, "OPEN", status["retry_after_seconds"]
    return True, status["state"], 0


def record_success(workspace_id: int) -> None:
    """Reset the circuit breaker to CLOSED after a healthy upstream response."""
    state_key, fail_key, open_key = _keys(workspace_id)
    try:
        redis_client.delete(fail_key, open_key)
        redis_client.set(state_key, "CLOSED", ex=3600)
    except RedisError:
        pass


def record_failure(workspace_id: int) -> str:
    """Record an upstream timeout/5xx/unreachable error and trip OPEN if threshold reached."""
    state_key, fail_key, open_key = _keys(workspace_id)
    try:
        current_state = redis_client.get(state_key) or "CLOSED"
        if current_state == "HALF_OPEN":
            redis_client.set(state_key, "OPEN", ex=COOLDOWN_SECONDS * 2)
            redis_client.set(open_key, str(time.time()), ex=COOLDOWN_SECONDS * 2)
            return "OPEN"

        failures = int(redis_client.incr(fail_key))
        redis_client.expire(fail_key, COOLDOWN_SECONDS * 4)
        if failures >= FAILURE_THRESHOLD:
            redis_client.set(state_key, "OPEN", ex=COOLDOWN_SECONDS * 2)
            redis_client.set(open_key, str(time.time()), ex=COOLDOWN_SECONDS * 2)
            return "OPEN"
        return "CLOSED"
    except (RedisError, ValueError, TypeError):
        return "CLOSED"


def reset_circuit(workspace_id: int) -> dict:
    """Manually close/reset the circuit breaker for *workspace_id*."""
    record_success(workspace_id)
    return get_circuit_status(workspace_id)
