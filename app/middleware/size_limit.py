from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings


class SizeLimitMiddleware(BaseHTTPMiddleware):
    """Enforce a maximum request body size while streaming.

    The middleware reads the incoming request body in chunks, aborting with
    ``HTTPException(status_code=413)`` as soon as the configured limit is
    exceeded.  The payload (up to the limit) is cached on the request so
    downstream handlers can still read ``await request.body()`` or
    ``request.stream()``.
    """

    async def dispatch(self, request: Request, call_next):
        max_bytes = settings.MAX_REQUEST_BODY_BYTES
        total = 0
        chunks = []
        async for chunk in request.stream():
            total += len(chunk)
            if total > max_bytes:
                raise HTTPException(
                    status_code=413, detail="Request payload too large"
                )
            chunks.append(chunk)

        body = b"".join(chunks)

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        request._receive = receive  # type: ignore[attr-defined]
        request._body = body  # type: ignore[attr-defined]
        request._stream_consumed = False  # type: ignore[attr-defined]
        return await call_next(request)
