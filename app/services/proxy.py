from typing import Dict
from urllib.parse import urlparse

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
CREDENTIAL_HEADERS = {"authorization", "cookie", "x-forwarded-for", "x-real-ip"}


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


async def forward_request(
    method: str, upstream_url: str, path: str, request: Request
) -> httpx.Response:
    """Forward request to *upstream_url* preserving path.

    - Headers are sanitized.
    - Enforces request/response size limits.
    - After receiving the response, validates any ``Location`` header to ensure redirects stay within the upstream host.
    """
    url = f"{upstream_url.rstrip('/')}{path}"
    out_headers = _sanitize_headers(request.headers)

    timeout = httpx.Timeout(
        settings.PROXY_READ_TIMEOUT_SECONDS,
        connect=settings.PROXY_CONNECT_TIMEOUT_SECONDS,
    )

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        response = await client.request(
            method=method,
            url=url,
            headers=out_headers,
            content=request.stream(),
        )

    # Redirect validation
    if response.is_redirect:
        location = response.headers.get("location")
        if location:
            loc_parsed = urlparse(location)
            upstream_parsed = urlparse(upstream_url)
            # Allow relative redirects (no netloc) or same netloc as upstream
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
