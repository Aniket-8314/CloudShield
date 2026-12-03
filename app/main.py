import os

from fastapi import FastAPI

from app.core.config import settings
from app.core.database import Base, SessionLocal, engine, ensure_schema
from app.core.seed import seed_policies

# Import all models so SQLAlchemy registers every table and relationship
from app.models.audit import AuditLog  # noqa: F401
from app.models.membership import Membership  # noqa: F401
from app.models.policy import Policy  # noqa: F401
from app.models.upstream import Upstream  # noqa: F401
from app.models.user import User  # noqa: F401
from app.models.workspace import Workspace  # noqa: F401

from app.api.audit import router as audit_router
from app.api.auth import router as auth_router
from app.api.gateway import router as gateway_router
from app.api.upstream import router as upstream_router
from app.api.users import router as users_router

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
    description="Zero-Trust Secure Access Gateway",
    version="1.0.0",
)


@app.on_event("startup")
async def validate_dev_upstream():
    if os.getenv("ENV", "development").lower() == "production" and settings.DEV_ALLOW_LOCAL_UPSTREAM:
        raise RuntimeError("DEV_ALLOW_LOCAL_UPSTREAM cannot be true in production mode")


# Register middlewares – request ID first so it wraps everything
app.add_middleware(RequestIdMiddleware)
app.add_middleware(SizeLimitMiddleware)
app.add_middleware(ErrorHandlerMiddleware)
app.add_middleware(SecurityHeadersMiddleware)

# Include routers
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(gateway_router)
app.include_router(audit_router)
app.include_router(upstream_router)


@app.get("/")
async def root():
    return {"service": "CloudShield", "status": "running"}


@app.get("/health")
async def health():
    return {"status": "healthy"}
