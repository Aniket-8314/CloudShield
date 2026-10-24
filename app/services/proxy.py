import os
import httpx
from typing import Dict, List
from starlette.datastructures import Headers
from app.core.config import settings

# Define which inbound headers are safe to forward to the upstream
SAFE_HEADERS = {
    "accept",
    "content-type",
    "user-agent",
    "x-custom-header",
}

# Hop-by-hop and credential headers to strip (case‑insensitive)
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
        # Drop hop‑by‑hop, credential and any header not explicitly allowed
        if lname in HOP_BY_HOP or lname in CREDENTIAL_HEADERS:
            continue
        if lname in SAFE_HEADERS:
            out[name] = value
    return out

async def forward_request(method: str, path: str, request: "fastapi.Request") -> httpx.Response:
    """Forward an incoming request to the configured BACKEND_URL.

    * Headers are sanitized according to the policy.
    * Connection and read time‑outs come from ``settings``.
    * The request body is streamed directly to httpx without loading it fully
      into memory – the caller (gateway endpoint) should have already applied
      size‑limit enforcement.
    """
    url = f"{os.getenv('BACKEND_URL', 'http://127.0.0.1:9000')}{path}"

    # Prepare headers
    out_headers = _sanitize_headers(request.headers)

    timeout = httpx.Timeout(
        connect=settings.PROXY_CONNECT_TIMEOUT_SECONDS,
        read=settings.PROXY_READ_TIMEOUT_SECONDS,
    )

    async with httpx.AsyncClient(timeout=timeout) as client:
        # Stream the request body directly (httpx will consume the async iterator)
        response = await client.request(
            method=method,
            url=url,
            headers=out_headers,
            content=request.stream(),
        )

    # Enforce a maximum response size – read up to limit+1 bytes
    max_resp = settings.MAX_RESPONSE_BODY_BYTES
    content = b""
    async for chunk in response.aiter_bytes():
        content += chunk
        if len(content) > max_resp:
            # Abort and raise a custom exception caught by the error handler
            raise httpx.HTTPError(f"Upstream response exceeds {max_resp} bytes")
    # Replace the original content with the truncated version for downstream use
    response._content = content  # type: ignore[attr-defined]
    return response
