import os
from fastapi import Request, HTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from app.core.config import settings


class SizeLimitMiddleware(BaseHTTPMiddleware):
    """Enforce a maximum request body size while streaming.

    The middleware reads the incoming request body in chunks, aborting with
    ``HTTPException(status_code=413)`` as soon as the configured limit is
    exceeded.  The entire payload (up to the limit) is re-attached to the
    request so downstream handlers can still read ``await request.body()`` or
    ``request.stream()``.
    """

    async def dispatch(self, request: Request, call_next):
        max_bytes = settings.MAX_REQUEST_BODY_BYTES
        total = 0
        chunks = []
        async for chunk in request.stream():
            total += len(chunk)
            if total > max_bytes:
                # Abort early – client will receive 413 Payload Too Large
                raise HTTPException(status_code=413, detail="Request payload too large")
            chunks.append(chunk)
        # Re‑assemble the body for downstream consumption
        body = b"".join(chunks)

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        # Starlette stores the receive callable on the request instance
        request._receive = receive  # type: ignore[attr-defined]
        response = await call_next(request)
        return response
