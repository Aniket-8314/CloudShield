import csv
import io
import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, require_workspace_admin
from app.core.database import get_db
from app.models.api_key import ApiKey
from app.models.audit import AuditLog
from app.models.membership import Membership
from app.models.policy import Policy
from app.models.upstream import Upstream
from app.models.user import User
from app.models.workspace import Workspace
from app.schemas.upstream import UpstreamRead
from app.schemas.workspace import (
    ApiKeyCreate,
    ApiKeyCreatedRead,
    ApiKeyRead,
    MembershipCreate,
    MembershipRead,
    PolicyCreate,
    PolicyRead,
    WorkspaceCreate,
    WorkspaceRead,
    WorkspaceSecretRead,
    WorkspaceUpdate,
    WorkspaceUpstreamCreate,
)
from app.services.alerts import send_webhook_alert, validate_webhook_url
from app.services.circuit_breaker import get_circuit_status, reset_circuit
from app.services.ip_ban import list_banned_ips, unban_ip
from app.services.keep_alive import warm_up_workspace
from app.services.response_cache import purge_workspace_cache
from app.services.security_check import run_workspace_security_check
from app.services.signing import generate_api_key
from app.services.upstream_manager import validate_upstream_url

router = APIRouter(prefix="/workspaces", tags=["Workspaces"])
IST = timezone(timedelta(hours=5, minutes=30))


def _format_ist(dt: datetime | None) -> str:
    if dt is None:
        return ""
    aware = dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return aware.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S IST")


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or f"ws-{secrets.token_hex(3)}"


def _normalize_origins(raw: str | None) -> str:
    if not raw or not raw.strip():
        return "*"
    cleaned = [item.strip().rstrip("/") for item in raw.split(",") if item.strip()]
    return ",".join(cleaned) or "*"


def _mask_webhook(url: str | None) -> str | None:
    if not url:
        return None
    if "discord.com" in url or "discordapp.com" in url:
        return "https://discord.com/api/webhooks/••••••••"
    if "api.telegram.org" in url:
        return "https://api.telegram.org/bot••••••••/sendMessage"
    return "https://••••••••"


def _workspace_to_read(ws: Workspace) -> WorkspaceRead:
    return WorkspaceRead(
        id=ws.id,
        name=ws.name,
        slug=ws.slug,
        owner_id=ws.owner_id,
        allowed_origins=ws.allowed_origins,
        rate_limit_per_minute=ws.rate_limit_per_minute,
        forward_authorization=bool(ws.forward_authorization),
        cache_enabled=bool(ws.cache_enabled),
        cache_ttl_seconds=ws.cache_ttl_seconds or 30,
        alert_webhook_url=_mask_webhook(ws.alert_webhook_url),
        has_alert_webhook=bool(ws.alert_webhook_url),
        alert_threshold=ws.alert_threshold or 10,
        maintenance_mode=bool(ws.maintenance_mode),
        auto_ban_enabled=bool(ws.auto_ban_enabled),
        auto_ban_threshold=ws.auto_ban_threshold or 15,
        auto_ban_minutes=ws.auto_ban_minutes or 15,
        keep_alive_enabled=bool(ws.keep_alive_enabled),
        keep_alive_path=ws.keep_alive_path or "/health",
        backup_upstream_url=ws.backup_upstream_url,
        last_security_score=ws.last_security_score,
        last_security_grade=ws.last_security_grade,
        gateway_path=f"/g/{ws.slug or ws.id}",
        created_at=ws.created_at,
    )


@router.post("/", response_model=WorkspaceRead, status_code=status.HTTP_201_CREATED)
def create_workspace(
    payload: WorkspaceCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    existing_name = db.query(Workspace).filter(Workspace.name == payload.name).first()
    if existing_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Workspace name already exists",
        )

    webhook = (payload.alert_webhook_url or "").strip() or None
    if webhook:
        validate_webhook_url(webhook)

    backup_url = (payload.backup_upstream_url or "").strip().rstrip("/") or None
    if backup_url:
        validate_upstream_url(backup_url)

    slug = payload.slug or _slugify(payload.name)
    if db.query(Workspace).filter(Workspace.slug == slug).first():
        slug = f"{slug}-{secrets.token_hex(2)}"

    ws = Workspace(
        name=payload.name,
        slug=slug,
        owner_id=current_user.id,
        allowed_origins=_normalize_origins(payload.allowed_origins),
        rate_limit_per_minute=payload.rate_limit_per_minute,
        forward_authorization=payload.forward_authorization,
        cache_enabled=payload.cache_enabled,
        cache_ttl_seconds=payload.cache_ttl_seconds,
        alert_webhook_url=webhook,
        alert_threshold=payload.alert_threshold,
        maintenance_mode=payload.maintenance_mode,
        auto_ban_enabled=payload.auto_ban_enabled,
        auto_ban_threshold=payload.auto_ban_threshold,
        auto_ban_minutes=payload.auto_ban_minutes,
        keep_alive_enabled=payload.keep_alive_enabled,
        keep_alive_path=payload.keep_alive_path if payload.keep_alive_path.startswith("/") else f"/{payload.keep_alive_path}",
        backup_upstream_url=backup_url,
        signing_secret=f"whsec_{secrets.token_hex(24)}",
    )
    db.add(ws)
    db.flush()

    membership = Membership(
        user_id=current_user.id,
        workspace_id=ws.id,
        role="admin",
    )
    db.add(membership)
    db.commit()
    db.refresh(ws)
    return _workspace_to_read(ws)


@router.get("/", response_model=list[WorkspaceRead])
def list_my_workspaces(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.role == "admin":
        workspaces = db.query(Workspace).order_by(Workspace.id.asc()).all()
    else:
        workspaces = (
            db.query(Workspace)
            .join(Membership, Membership.workspace_id == Workspace.id)
            .filter(Membership.user_id == current_user.id)
            .order_by(Workspace.id.asc())
            .all()
        )
    return [_workspace_to_read(ws) for ws in workspaces]


@router.get("/{workspace_id}", response_model=WorkspaceRead)
def get_workspace(
    ctx=Depends(require_workspace_admin),
):
    _, workspace, _ = ctx
    return _workspace_to_read(workspace)


@router.put("/{workspace_id}", response_model=WorkspaceRead)
def update_workspace(
    payload: WorkspaceUpdate,
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    if payload.name is not None:
        workspace.name = payload.name
    if payload.allowed_origins is not None:
        workspace.allowed_origins = _normalize_origins(payload.allowed_origins)
    if payload.rate_limit_per_minute is not None:
        workspace.rate_limit_per_minute = payload.rate_limit_per_minute
    if payload.forward_authorization is not None:
        workspace.forward_authorization = payload.forward_authorization
    if payload.cache_enabled is not None:
        workspace.cache_enabled = payload.cache_enabled
    if payload.cache_ttl_seconds is not None:
        workspace.cache_ttl_seconds = payload.cache_ttl_seconds
    if payload.clear_alert_webhook:
        workspace.alert_webhook_url = None
    elif payload.alert_webhook_url is not None:
        cleaned_hook = payload.alert_webhook_url.strip()
        if cleaned_hook and "••••••••" not in cleaned_hook:
            validate_webhook_url(cleaned_hook)
            workspace.alert_webhook_url = cleaned_hook
    if payload.alert_threshold is not None:
        workspace.alert_threshold = payload.alert_threshold
    if payload.maintenance_mode is not None:
        workspace.maintenance_mode = payload.maintenance_mode
    if payload.auto_ban_enabled is not None:
        workspace.auto_ban_enabled = payload.auto_ban_enabled
    if payload.auto_ban_threshold is not None:
        workspace.auto_ban_threshold = payload.auto_ban_threshold
    if payload.auto_ban_minutes is not None:
        workspace.auto_ban_minutes = payload.auto_ban_minutes
    if payload.keep_alive_enabled is not None:
        workspace.keep_alive_enabled = payload.keep_alive_enabled
    if payload.keep_alive_path is not None:
        kp = payload.keep_alive_path.strip() or "/health"
        workspace.keep_alive_path = kp if kp.startswith("/") else f"/{kp}"
    if payload.backup_upstream_url is not None:
        burl = payload.backup_upstream_url.strip().rstrip("/") or None
        if burl:
            validate_upstream_url(burl)
        workspace.backup_upstream_url = burl
    db.commit()
    db.refresh(workspace)
    return _workspace_to_read(workspace)


@router.get("/{workspace_id}/secret", response_model=WorkspaceSecretRead)
def get_workspace_secret(ctx=Depends(require_workspace_admin)):
    _, workspace, _ = ctx
    return WorkspaceSecretRead(
        workspace_id=workspace.id,
        slug=workspace.slug,
        signing_secret=workspace.signing_secret,
    )


@router.post("/{workspace_id}/secret/rotate", response_model=WorkspaceSecretRead)
def rotate_workspace_secret(
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    workspace.signing_secret = f"whsec_{secrets.token_hex(24)}"
    db.commit()
    db.refresh(workspace)
    return WorkspaceSecretRead(
        workspace_id=workspace.id,
        slug=workspace.slug,
        signing_secret=workspace.signing_secret,
    )


# ---------- Upstreams (per workspace) ----------

@router.post(
    "/{workspace_id}/upstreams",
    response_model=UpstreamRead,
    status_code=status.HTTP_201_CREATED,
)
def add_workspace_upstream(
    payload: WorkspaceUpstreamCreate,
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    url_str = str(payload.url).rstrip("/")
    validate_upstream_url(url_str)

    # Deactivate older upstreams in this workspace so the latest one is active
    db.query(Upstream).filter(
        Upstream.workspace_id == workspace.id,
        Upstream.is_active.is_(True),
    ).update({"is_active": False})

    upstream = Upstream(
        workspace_id=workspace.id,
        url=url_str,
        is_active=True,
    )
    db.add(upstream)
    db.commit()
    db.refresh(upstream)
    return upstream


@router.get("/{workspace_id}/upstreams", response_model=list[UpstreamRead])
def list_workspace_upstreams(
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    return (
        db.query(Upstream)
        .filter(Upstream.workspace_id == workspace.id)
        .order_by(Upstream.id.desc())
        .all()
    )


@router.delete(
    "/{workspace_id}/upstreams/{upstream_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def deactivate_workspace_upstream(
    upstream_id: int,
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    upstream = (
        db.query(Upstream)
        .filter(
            Upstream.id == upstream_id,
            Upstream.workspace_id == workspace.id,
        )
        .first()
    )
    if not upstream:
        raise HTTPException(status_code=404, detail="Upstream not found")
    upstream.is_active = False
    db.commit()
    return None


# ---------- Policies (per workspace) ----------

@router.post(
    "/{workspace_id}/policies",
    response_model=PolicyRead,
    status_code=status.HTTP_201_CREATED,
)
def create_workspace_policy(
    payload: PolicyCreate,
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    resource = payload.resource if payload.resource.startswith("/") or payload.resource == "*" else f"/{payload.resource}"
    policy = Policy(
        workspace_id=workspace.id,
        name=payload.name,
        role=payload.role,
        resource=resource,
        action=payload.action.upper(),
        effect=payload.effect.upper(),
        priority=payload.priority,
        enabled=payload.enabled,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return policy


@router.get("/{workspace_id}/policies", response_model=list[PolicyRead])
def list_workspace_policies(
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    return (
        db.query(Policy)
        .filter(Policy.workspace_id == workspace.id)
        .order_by(Policy.priority.desc(), Policy.id.asc())
        .all()
    )


@router.delete(
    "/{workspace_id}/policies/{policy_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_workspace_policy(
    policy_id: int,
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    policy = (
        db.query(Policy)
        .filter(Policy.id == policy_id, Policy.workspace_id == workspace.id)
        .first()
    )
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    db.delete(policy)
    db.commit()
    return None


# ---------- Memberships (instant grant & revocation) ----------

@router.post(
    "/{workspace_id}/members",
    response_model=MembershipRead,
    status_code=status.HTTP_201_CREATED,
)
def add_workspace_member(
    payload: MembershipCreate,
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    user = db.query(User).filter(User.username == payload.username).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    existing = (
        db.query(Membership)
        .filter(
            Membership.user_id == user.id,
            Membership.workspace_id == workspace.id,
        )
        .first()
    )
    if existing:
        existing.role = payload.role
        db.commit()
        db.refresh(existing)
        return MembershipRead(
            id=existing.id,
            user_id=existing.user_id,
            workspace_id=existing.workspace_id,
            role=existing.role,
            username=user.username,
            created_at=existing.created_at,
        )
    membership = Membership(
        user_id=user.id,
        workspace_id=workspace.id,
        role=payload.role,
    )
    db.add(membership)
    db.commit()
    db.refresh(membership)
    return MembershipRead(
        id=membership.id,
        user_id=membership.user_id,
        workspace_id=membership.workspace_id,
        role=membership.role,
        username=user.username,
        created_at=membership.created_at,
    )


@router.get("/{workspace_id}/members", response_model=list[MembershipRead])
def list_workspace_members(
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    rows = (
        db.query(Membership, User.username)
        .join(User, User.id == Membership.user_id)
        .filter(Membership.workspace_id == workspace.id)
        .all()
    )
    return [
        MembershipRead(
            id=m.id,
            user_id=m.user_id,
            workspace_id=m.workspace_id,
            role=m.role,
            username=username,
            created_at=m.created_at,
        )
        for m, username in rows
    ]


@router.delete(
    "/{workspace_id}/members/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def revoke_workspace_member(
    user_id: int,
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    membership = (
        db.query(Membership)
        .filter(
            Membership.user_id == user_id,
            Membership.workspace_id == workspace.id,
        )
        .first()
    )
    if not membership:
        raise HTTPException(status_code=404, detail="Membership not found")
    db.delete(membership)
    db.commit()
    return None


# ---------- API Keys ----------

@router.post(
    "/{workspace_id}/api-keys",
    response_model=ApiKeyCreatedRead,
    status_code=status.HTTP_201_CREATED,
)
def create_workspace_api_key(
    payload: ApiKeyCreate,
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    current_user, workspace, _ = ctx
    raw_key, key_prefix, key_hash = generate_api_key()
    expires_at = None
    if payload.expires_in_days is not None:
        expires_at = datetime.now(timezone.utc) + timedelta(days=payload.expires_in_days)

    api_key = ApiKey(
        workspace_id=workspace.id,
        created_by_user_id=current_user.id,
        name=payload.name,
        key_prefix=key_prefix,
        key_hash=key_hash,
        role=payload.role,
        scopes=payload.scopes,
        is_active=True,
        expires_at=expires_at,
    )
    db.add(api_key)
    db.commit()
    db.refresh(api_key)
    return ApiKeyCreatedRead(
        id=api_key.id,
        workspace_id=api_key.workspace_id,
        name=api_key.name,
        key_prefix=api_key.key_prefix,
        role=api_key.role,
        scopes=api_key.scopes,
        is_active=api_key.is_active,
        expires_at=api_key.expires_at,
        last_used_at=api_key.last_used_at,
        created_at=api_key.created_at,
        raw_key=raw_key,
    )


@router.get("/{workspace_id}/api-keys", response_model=list[ApiKeyRead])
def list_workspace_api_keys(
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    return (
        db.query(ApiKey)
        .filter(ApiKey.workspace_id == workspace.id)
        .order_by(ApiKey.id.desc())
        .all()
    )


@router.delete(
    "/{workspace_id}/api-keys/{key_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def revoke_workspace_api_key(
    key_id: int,
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    api_key = (
        db.query(ApiKey)
        .filter(ApiKey.id == key_id, ApiKey.workspace_id == workspace.id)
        .first()
    )
    if not api_key:
        raise HTTPException(status_code=404, detail="API key not found")
    api_key.is_active = False
    db.commit()
    return None


# ---------- Workspace Audit Logs & Integration Snippets ----------

@router.get("/{workspace_id}/audit-logs")
def get_workspace_audit_logs(
    decision: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    query = db.query(AuditLog).filter(AuditLog.workspace_id == workspace.id)
    if decision and decision.upper() in ("ALLOW", "DENY"):
        query = query.filter(AuditLog.decision == decision.upper())
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(
            or_(
                AuditLog.resource.ilike(pattern),
                AuditLog.request_id.ilike(pattern),
                AuditLog.reason.ilike(pattern),
            )
        )
    logs = query.order_by(AuditLog.timestamp.desc()).limit(limit).all()
    return [
        {
            "user_id": log.user_id,
            "workspace_id": log.workspace_id,
            "request_id": log.request_id,
            "upstream_id": log.upstream_id,
            "resource": log.resource,
            "action": log.action,
            "decision": log.decision,
            "reason": log.reason,
            "timestamp": log.timestamp,
        }
        for log in logs
    ]


@router.get("/{workspace_id}/audit-logs/export")
def export_workspace_audit_logs_csv(
    decision: str | None = Query(default=None),
    search: str | None = Query(default=None),
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    query = db.query(AuditLog).filter(AuditLog.workspace_id == workspace.id)
    if decision and decision.upper() in ("ALLOW", "DENY"):
        query = query.filter(AuditLog.decision == decision.upper())
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(
            or_(
                AuditLog.resource.ilike(pattern),
                AuditLog.request_id.ilike(pattern),
                AuditLog.reason.ilike(pattern),
            )
        )
    logs = query.order_by(AuditLog.timestamp.desc()).limit(1000).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["timestamp_ist", "decision", "action", "resource", "request_id", "user_id", "upstream_id", "reason"])
    for l in logs:
        writer.writerow([_format_ist(l.timestamp), l.decision, l.action, l.resource, l.request_id, l.user_id, l.upstream_id, l.reason])

    filename = f"cloudshield-audit-{workspace.slug or workspace.id}.csv"
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{workspace_id}/integration")
def get_workspace_integration(
    request: Request,
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    base_url = str(request.base_url).rstrip("/")
    gateway_url = f"{base_url}/g/{workspace.slug or workspace.id}"
    upstream = (
        db.query(Upstream)
        .filter(Upstream.workspace_id == workspace.id, Upstream.is_active.is_(True))
        .first()
    )

    express_snippet = f"""// Express.js middleware to block direct backend access & verify CloudShield HMAC
const crypto = require("crypto");

function verifyCloudShield(req, res, next) {{
  const secret = process.env.CLOUDSHIELD_SIGNING_SECRET;
  const ts = req.header("X-CloudShield-Timestamp");
  const sig = req.header("X-CloudShield-Signature");
  const rid = req.header("X-CloudShield-Request-Id") || "";
  if (!ts || !sig || Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > 30) {{
    return res.status(403).json({{ error: "Direct backend access forbidden" }});
  }}
  const payload = `${{ts}}.${{req.method.toUpperCase()}}.${{req.path}}.${{rid}}`;
  const expected = crypto.createHmac("sha256", secret).update(payload).digest("hex");
  if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(sig))) {{
    return res.status(403).json({{ error: "Invalid gateway signature" }});
  }}
  next();
}}
app.use(verifyCloudShield);"""

    fastapi_snippet = """# FastAPI middleware to block direct backend access & verify CloudShield HMAC
import hmac, hashlib, os, time
from fastapi import Request
from fastapi.responses import JSONResponse

@app.middleware("http")
async def verify_cloudshield(request: Request, call_next):
    secret = os.environ["CLOUDSHIELD_SIGNING_SECRET"]
    ts = request.headers.get("X-CloudShield-Timestamp", "")
    sig = request.headers.get("X-CloudShield-Signature", "")
    rid = request.headers.get("X-CloudShield-Request-Id", "")
    if not ts.isdigit() or abs(int(time.time()) - int(ts)) > 30:
        return JSONResponse({"detail": "Direct backend access forbidden"}, status_code=403)
    payload = f"{ts}.{request.method.upper()}.{request.url.path}.{rid}".encode()
    expected = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return JSONResponse({"detail": "Invalid gateway signature"}, status_code=403)
    return await call_next(request)"""

    badge_url = f"{base_url}/badge/{workspace.slug or workspace.id}.svg"
    return {
        "workspace_id": workspace.id,
        "slug": workspace.slug,
        "gateway_url": gateway_url,
        "badge_url": badge_url,
        "badge_markdown": f"[![Protected by CloudShield]({badge_url})]({base_url}/dashboard)",
        "active_upstream": upstream.url if upstream else None,
        "allowed_origins": workspace.allowed_origins,
        "signing_secret": workspace.signing_secret,
        "express_middleware": express_snippet,
        "fastapi_middleware": fastapi_snippet,
    }


# ---------- Security Posture Check, Analytics, Circuit Breaker, Cache & Alerts ----------

@router.get("/{workspace_id}/security-check")
async def check_workspace_security(
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    return await run_workspace_security_check(db, workspace)


@router.get("/{workspace_id}/analytics")
def get_workspace_analytics(
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    logs = (
        db.query(AuditLog)
        .filter(AuditLog.workspace_id == workspace.id)
        .order_by(AuditLog.timestamp.desc())
        .limit(500)
        .all()
    )
    total = len(logs)
    allowed = sum(1 for l in logs if l.decision == "ALLOW")
    denied = sum(1 for l in logs if l.decision == "DENY")
    rate_limited = sum(1 for l in logs if l.reason == "rate_limit_exceeded")
    cache_hits = sum(1 for l in logs if (l.reason or "").startswith("cache_hit"))

    resource_counts: dict[str, dict[str, int]] = {}
    for l in logs:
        bucket = resource_counts.setdefault(l.resource, {"allow": 0, "deny": 0, "total": 0})
        bucket["total"] += 1
        if l.decision == "ALLOW":
            bucket["allow"] += 1
        else:
            bucket["deny"] += 1

    top_resources = sorted(
        [{"resource": res, **counts} for res, counts in resource_counts.items()],
        key=lambda x: x["total"],
        reverse=True,
    )[:6]

    # 12-hour traffic trend buckets in Indian Standard Time (IST, UTC+05:30)
    now_ist = datetime.now(IST)
    buckets = []
    for i in range(11, -1, -1):
        slot_start = (now_ist - timedelta(hours=i)).replace(minute=0, second=0, microsecond=0)
        slot_end = slot_start + timedelta(hours=1)
        a_cnt = 0
        d_cnt = 0
        for l in logs:
            ts = l.timestamp
            if ts is None:
                continue
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            ts_ist = ts.astimezone(IST)
            if slot_start <= ts_ist < slot_end:
                if l.decision == "ALLOW":
                    a_cnt += 1
                else:
                    d_cnt += 1
        buckets.append(
            {
                "label": slot_start.strftime("%H:00"),
                "allow": a_cnt,
                "deny": d_cnt,
            }
        )

    return {
        "total_requests": total,
        "allowed": allowed,
        "denied": denied,
        "rate_limited": rate_limited,
        "cache_hits": cache_hits,
        "allow_rate_pct": round((allowed / total) * 100, 1) if total else 0.0,
        "top_resources": top_resources,
        "hourly_trend": buckets,
        "circuit_breaker": get_circuit_status(workspace.id),
    }


@router.get("/{workspace_id}/circuit-breaker")
def get_workspace_circuit_breaker(ctx=Depends(require_workspace_admin)):
    _, workspace, _ = ctx
    return get_circuit_status(workspace.id)


@router.post("/{workspace_id}/circuit-breaker/reset")
def reset_workspace_circuit_breaker(ctx=Depends(require_workspace_admin)):
    _, workspace, _ = ctx
    return reset_circuit(workspace.id)


@router.post("/{workspace_id}/cache/purge")
def purge_cache_endpoint(ctx=Depends(require_workspace_admin)):
    _, workspace, _ = ctx
    cleared = purge_workspace_cache(workspace.id)
    return {"workspace_id": workspace.id, "cleared_entries": cleared}


@router.post("/{workspace_id}/alerts/test")
async def test_workspace_alert(ctx=Depends(require_workspace_admin)):
    _, workspace, _ = ctx
    if not workspace.alert_webhook_url:
        raise HTTPException(
            status_code=400, detail="Configure an alert webhook URL in Tab 1 first"
        )
    ok, detail = await send_webhook_alert(
        workspace.alert_webhook_url,
        f"🛡️ **CloudShield Test Alert** — alerts are working for workspace `{workspace.name}` (`{workspace.slug or workspace.id}`)!",
    )
    if not ok:
        raise HTTPException(status_code=400, detail=detail)
    return {"status": "sent", "detail": detail}


# ---------- Mini Fail2Ban & Cold-Start Warmer ----------

@router.get("/{workspace_id}/banned-ips")
def get_workspace_banned_ips(ctx=Depends(require_workspace_admin)):
    _, workspace, _ = ctx
    return list_banned_ips(workspace.id)


@router.delete("/{workspace_id}/banned-ips/{ip}", status_code=status.HTTP_204_NO_CONTENT)
def unban_workspace_ip(ip: str, ctx=Depends(require_workspace_admin)):
    _, workspace, _ = ctx
    unban_ip(workspace.id, ip)
    return None


@router.post("/{workspace_id}/warm-up")
async def warm_up_workspace_endpoint(
    ctx=Depends(require_workspace_admin),
    db: Session = Depends(get_db),
):
    _, workspace, _ = ctx
    return await warm_up_workspace(db, workspace)
