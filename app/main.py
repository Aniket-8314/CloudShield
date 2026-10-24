from fastapi import FastAPI

from app.core.database import Base, engine, SessionLocal
from app.core.seed import seed_policies

from app.api.auth import router as auth_router
from app.api.users import router as users_router
from app.api.gateway import router as gateway_router
from app.api.audit import router as audit_router

from app.middleware.security import SecurityHeadersMiddleware
from app.middleware.request_id import RequestIdMiddleware
from app.middleware.size_limit import SizeLimitMiddleware
from app.middleware.error_handler import ErrorHandlerMiddleware

# Create tables (existing behavior)
Base.metadata.create_all(bind=engine)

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

# Startup validation for unsafe dev configuration
import os
from app.core.config import settings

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

@app.get("/")
async def root():
    return {"service": "CloudShield", "status": "running"}

@app.get("/health")
async def health():
    return {"status": "healthy"}
