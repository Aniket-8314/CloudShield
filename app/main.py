import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.core.config import settings
from app.core.database import Base, SessionLocal, engine, ensure_schema
from app.core.seed import seed_policies

# Import all models so SQLAlchemy registers every table and relationship
from app.models.api_key import ApiKey  # noqa: F401
from app.models.audit import AuditLog  # noqa: F401
from app.models.membership import Membership  # noqa: F401
from app.models.policy import Policy  # noqa: F401
from app.models.upstream import Upstream  # noqa: F401
from app.models.user import User  # noqa: F401
from app.models.workspace import Workspace  # noqa: F401

from app.api.audit import router as audit_router
from app.api.auth import router as auth_router
from app.api.badges import router as badges_router
from app.api.gateway import router as gateway_router, saas_router
from app.api.upstream import router as upstream_router
from app.api.users import router as users_router
from app.api.workspaces import router as workspaces_router
from app.services.keep_alive import keep_alive_loop

from app.middleware.error_handler import ErrorHandlerMiddleware
from app.middleware.request_id import RequestIdMiddleware
from app.middleware.security import SecurityHeadersMiddleware
from app.middleware.size_limit import SizeLimitMiddleware

# Create tables and ensure any new columns exist on pre-existing DBs
Base.metadata.create_all(bind=engine)
ensure_schema(engine)

# Seed initial data
db = SessionLocal()
try:
    seed_policies(db)
finally:
    db.close()

app = FastAPI(
    title="CloudShield",
    description="Zero-Trust Secure Access Gateway & Developer Portal",
    version="2.0.0",
)


@app.on_event("startup")
async def validate_dev_upstream():
    import asyncio
    import sys
    from app.core.security import SECRET_KEY
    env_name = os.getenv("ENV", "development").lower()
    if env_name == "production" and settings.DEV_ALLOW_LOCAL_UPSTREAM:
        raise RuntimeError("DEV_ALLOW_LOCAL_UPSTREAM cannot be true in production mode")
    if env_name == "production" and SECRET_KEY == "development-secret":
        raise RuntimeError("SECRET_KEY must be set to a strong secret in production mode")
    if "pytest" not in sys.modules and os.getenv("DISABLE_KEEP_ALIVE") != "1":
        asyncio.create_task(keep_alive_loop())


class ControlPlaneCORSMiddleware:
    """Apply global CORS on control-plane routes, leaving `/g/*` to workspace CORS."""

    def __init__(self, app_inner, allow_origins: list[str]):
        self.app_inner = app_inner
        self.cors = CORSMiddleware(
            app=app_inner,
            allow_origins=allow_origins,
            allow_credentials=False,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http" and scope.get("path", "").startswith("/g/"):
            await self.app_inner(scope, receive, send)
            return
        await self.cors(scope, receive, send)


# Register middlewares – Starlette wraps in reverse order, so outer layers go last
app.add_middleware(SizeLimitMiddleware)
app.add_middleware(ErrorHandlerMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RequestIdMiddleware)

cors_origins = [
    o.strip() for o in settings.CORS_ALLOW_ORIGINS.split(",") if o.strip()
] or ["*"]
app.add_middleware(ControlPlaneCORSMiddleware, allow_origins=cors_origins)

# Include routers
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(gateway_router)
app.include_router(saas_router)
app.include_router(audit_router)
app.include_router(upstream_router)
app.include_router(workspaces_router)
app.include_router(badges_router)

STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
async def home():
    return FileResponse(
        STATIC_DIR / "home.html",
        headers={"Cache-Control": "no-store"},
    )


@app.get("/guide", include_in_schema=False)
async def guide():
    return FileResponse(
        STATIC_DIR / "home.html",
        headers={"Cache-Control": "no-store"},
    )


@app.get("/api/status")
async def api_status():
    return {
        "service": "CloudShield",
        "status": "running",
        "home": "/",
        "dashboard": "/dashboard",
        "docs": "/docs",
    }


@app.get("/health")
async def health():
    return {"status": "healthy"}


@app.get("/dashboard", include_in_schema=False)
async def dashboard():
    return FileResponse(
        STATIC_DIR / "dashboard.html",
        headers={"Cache-Control": "no-store"},
    )
