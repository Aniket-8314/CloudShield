import asyncio
import time

import httpx
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.upstream import Upstream
from app.models.workspace import Workspace
from app.services.upstream_manager import validate_upstream_url

KEEP_ALIVE_INTERVAL_SECONDS = 12 * 60  # 12 minutes (before Render's 15m idle sleep)


async def warm_up_workspace(db: Session, workspace: Workspace) -> dict:
    """Ping a workspace's active upstream health path and return status + latency."""
    upstream = (
        db.query(Upstream)
        .filter(Upstream.workspace_id == workspace.id, Upstream.is_active.is_(True))
        .first()
    )
    if not upstream:
        raise HTTPException(status_code=404, detail="No active upstream configured")

    validate_upstream_url(upstream.url)
    path = workspace.keep_alive_path or "/health"
    if not path.startswith("/"):
        path = f"/{path}"
    target = f"{upstream.url.rstrip('/')}{path}"

    start = time.monotonic()
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(30.0, connect=5.0), follow_redirects=False
        ) as client:
            resp = await client.get(target)
        latency_ms = round((time.monotonic() - start) * 1000)
        return {
            "url": target,
            "status_code": resp.status_code,
            "latency_ms": latency_ms,
            "warm": 200 <= resp.status_code < 500,
        }
    except httpx.RequestError as exc:
        latency_ms = round((time.monotonic() - start) * 1000)
        return {
            "url": target,
            "status_code": None,
            "latency_ms": latency_ms,
            "warm": False,
            "error": type(exc).__name__,
        }


async def keep_alive_loop() -> None:
    """Periodically ping workspaces with keep-alive enabled so free tiers stay warm."""
    while True:
        await asyncio.sleep(KEEP_ALIVE_INTERVAL_SECONDS)
        db = SessionLocal()
        try:
            targets = (
                db.query(Workspace)
                .filter(
                    Workspace.keep_alive_enabled.is_(True),
                    Workspace.maintenance_mode.is_(False),
                )
                .all()
            )
            for ws in targets:
                try:
                    await warm_up_workspace(db, ws)
                except Exception:
                    continue
        finally:
            db.close()
