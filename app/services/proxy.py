import ipaddress
from typing import Dict, Optional
from urllib.parse import urlparse, urlunparse

import httpx
from fastapi import HTTPException, Request, status
from starlette.datastructures import Headers

from app.core.config import settings

# Define which inbound headers are safe to forward to the upstream
SAFE_HEADERS = {
    "accept",
    "content-type",
    "user-agent",
    "x-custom-header",
}

# Hop-by-hop and credential headers to strip (case-insensitive)
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}
CREDENTIAL_HEADERS = {"authorization", "cookie", "x-forwarded-for", "x-real-ip", "x-api-key"}


def _sanitize_headers(in_headers: Headers) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for name, value in in_headers.items():
        lname = name.lower()
        # Drop hop-by-hop, credential and any header not explicitly allowed
        if lname in HOP_BY_HOP or lname in CREDENTIAL_HEADERS:
            continue
        if lname in SAFE_HEADERS:
            out[name] = value
    return out


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _apply_dns_pin(
    url: str, pinned_ip: Optional[str], out_headers: Dict[str, str]
) -> tuple[str, Optional[dict]]:
    """Rewrite *url* to connect to *pinned_ip* while preserving Host & TLS SNI."""
    if not pinned_ip:
        return url, None
    parsed = urlparse(url)
    host = parsed.hostname
    if not host or _is_ip_literal(host) or not _is_ip_literal(pinned_ip):
        return url, None

    pinned_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    netloc = f"{pinned_host}:{parsed.port}" if parsed.port else pinned_host
    pinned_url = urlunparse(parsed._replace(netloc=netloc))
    out_headers["Host"] = parsed.netloc
    extensions = (
        {"sni_hostname": host.encode("ascii")} if parsed.scheme == "https" else None
    )
    return pinned_url, extensions


async def forward_request(
    method: str,
    upstream_url: str,
    path: str,
    request: Request,
    extra_headers: Optional[Dict[str, str]] = None,
    query_string: str = "",
    forward_authorization: bool = False,
    pinned_ip: Optional[str] = None,
) -> httpx.Response:
    """Forward request to *upstream_url* preserving path and optional query string.

    - Inbound headers are sanitized via ``SAFE_HEADERS`` allowlist.
    - When ``forward_authorization=True``, the inbound ``Authorization`` header
      is passed through so backends with their own JWT login continue working
      when callers authenticate to CloudShield via ``X-API-Key``.
    - When ``pinned_ip`` is given, connects directly to that validated IP while
      preserving ``Host`` and TLS ``sni_hostname`` (closes DNS-rebinding TOCTOU).
    - Optional ``extra_headers`` (such as CloudShield HMAC origin-verification headers)
      are added after sanitization.
    - Enforces response size limits and validates ``Location`` headers to block
      redirects to external hosts.
    """
    normalized_path = path if path.startswith("/") else f"/{path}"
    url = f"{upstream_url.rstrip('/')}{normalized_path}"
    if query_string:
        url = f"{url}?{query_string}"

    out_headers = _sanitize_headers(request.headers)
    if forward_authorization:
        auth_val = request.headers.get("authorization")
        if auth_val:
            out_headers["Authorization"] = auth_val
    if extra_headers:
        out_headers.update(extra_headers)

    target_url, extensions = _apply_dns_pin(url, pinned_ip, out_headers)

    timeout = httpx.Timeout(
        settings.PROXY_READ_TIMEOUT_SECONDS,
        connect=settings.PROXY_CONNECT_TIMEOUT_SECONDS,
    )

    body = await request.body()
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            response = await client.request(
                method=method,
                url=target_url,
                headers=out_headers,
                content=body if body else None,
                extensions=extensions,
            )
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Upstream backend timed out",
        ) from exc
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Upstream backend unreachable: {type(exc).__name__}",
        ) from exc

    # Redirect validation
    if response.is_redirect:
        location = response.headers.get("location")
        if location:
            loc_parsed = urlparse(location)
            upstream_parsed = urlparse(upstream_url)
            if loc_parsed.netloc and loc_parsed.netloc != upstream_parsed.netloc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Upstream attempted redirect to external host",
                )

    # Enforce response size limit
    max_resp = settings.MAX_RESPONSE_BODY_BYTES
    content = b""
    async for chunk in response.aiter_bytes():
        content += chunk
        if len(content) > max_resp:
            raise httpx.HTTPError(f"Upstream response exceeds {max_resp} bytes")
    response._content = content  # type: ignore[attr-defined]
    return response
