from urllib.parse import urlparse

import httpx
from fastapi import HTTPException, status
from redis.exceptions import RedisError

from app.core.redis import redis_client
from app.services.upstream_manager import _is_ip_forbidden, _resolve_hostname

ALERT_WINDOW_SECONDS = 60
ALERT_COOLDOWN_SECONDS = 300  # At most 1 alert per 5 minutes per workspace


def validate_webhook_url(url: str) -> None:
    """Ensure alert webhook URL uses HTTPS and resolves to a public IP (SSRF-safe)."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Alert webhook URL must use https://",
        )
    if not parsed.hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Alert webhook URL must contain a hostname",
        )
    ips = _resolve_hostname(parsed.hostname)
    for ip in ips:
        if _is_ip_forbidden(ip):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Alert webhook resolves to forbidden network {ip}",
            )


def _build_webhook_payload(webhook_url: str, message: str) -> dict:
    """Format payload automatically for Discord, Telegram, or generic Slack-like webhooks."""
    host = (urlparse(webhook_url).hostname or "").lower()
    if "discord.com" in host or "discordapp.com" in host:
        return {"content": message}
    if "api.telegram.org" in host:
        # Works when user pastes https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>
        return {"text": message}
    return {"text": message, "content": message}


async def send_webhook_alert(webhook_url: str, message: str) -> tuple[bool, str]:
    """Send an alert message to Discord/Telegram/generic webhook."""
    try:
        validate_webhook_url(webhook_url)
    except HTTPException as exc:
        return False, str(exc.detail)

    payload = _build_webhook_payload(webhook_url, message)
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(8.0), follow_redirects=False) as client:
            resp = await client.post(webhook_url, json=payload)
        if 200 <= resp.status_code < 300:
            return True, f"Sent (HTTP {resp.status_code})"
        return False, f"Webhook returned HTTP {resp.status_code}"
    except httpx.RequestError as exc:
        return False, f"Webhook error: {type(exc).__name__}"


def should_trigger_attack_alert(workspace_id: int, threshold: int) -> tuple[bool, int]:
    """Increment deny/rate-limit counter and return ``(should_send, count)`` with cooldown."""
    count_key = f"alert:{workspace_id}:blocks"
    cooldown_key = f"alert:{workspace_id}:cooldown"
    try:
        count = int(redis_client.incr(count_key))
        if count == 1:
            redis_client.expire(count_key, ALERT_WINDOW_SECONDS)
        if count >= threshold and not redis_client.get(cooldown_key):
            redis_client.set(cooldown_key, "1", ex=ALERT_COOLDOWN_SECONDS)
            return True, count
        return False, count
    except (RedisError, ValueError, TypeError):
        return False, 0
