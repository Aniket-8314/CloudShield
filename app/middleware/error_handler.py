import os
import traceback
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from app.middleware.request_id import get_current_request_id

class ErrorHandlerMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        try:
            response = await call_next(request)
            return response
        except Exception as exc:
            # Determine appropriate status code
            status_code = getattr(exc, "status_code", 500)
            is_debug = os.getenv("DEBUG", "false").lower() == "true"
            is_prod = os.getenv("ENV", "development").lower() == "production"
            if status_code >= 500 and is_prod and not is_debug:
                detail = "Internal server error"
            else:
                detail = str(exc)
                if is_debug:
                    detail += "\n" + traceback.format_exc()
            error_body = {
                "error": "internal_server_error" if status_code == 500 else "error",
                "detail": detail,
                "request_id": get_current_request_id(),
            }
            return JSONResponse(status_code=status_code, content=error_body)
