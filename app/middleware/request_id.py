import uuid
import contextvars
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

# Context variable that stores the request id for the current request
request_id_ctx = contextvars.ContextVar("request_id", default=None)

class RequestIdMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # Generate a UUID v4 for every incoming request
        rid = str(uuid.uuid4())
        # Store it in the context var so other code (logging, audit) can retrieve it
        token = request_id_ctx.set(rid)
        # Ensure the response carries the header
        response: Response = await call_next(request)
        response.headers["X-Request-Id"] = rid
        # Clean up the context var after the response is sent
        request_id_ctx.reset(token)
        return response

def get_current_request_id() -> str | None:
    """Utility for other modules (e.g., audit) to retrieve the request id."""
    return request_id_ctx.get()
