from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request, Response
from sqlalchemy.orm import Session

from app.core.auth import (
    get_current_user,
    get_current_workspace_user,
    oauth2_scheme_optional,
    resolve_workspace_principal,
)
from app.core.database import get_db
from app.middleware.request_id import get_current_request_id
from app.models.membership import Membership
from app.models.user import User
from app.models.workspace import Workspace
from app.services.alerts import send_webhook_alert, should_trigger_attack_alert
from app.services.audit import create_audit_log
from app.services.circuit_breaker import (
    allow_request as cb_allow_request,
    record_failure as cb_record_failure,
    record_success as cb_record_success,
)
from app.services.ip_ban import get_client_ip, is_ip_banned, record_ip_failure
from app.services.policy_engine import check_policy
from app.services.proxy import forward_request
from app.services.rate_limiter import check_rate_limit
from app.services.response_cache import (
    build_cache_key,
    get_cached_response,
    set_cached_response,
)
from app.services.signing import sign_upstream_request
from app.services.upstream_manager import (
    resolve_upstream,
    validate_and_pin_upstream,
    validate_upstream_url,
)

router = APIRouter(prefix="/gateway", tags=["Gateway"])
saas_router = APIRouter(prefix="/g", tags=["SaaS Gateway"])


def _parse_allowed_origins(raw: str | None) -> list[str]:
    if not raw or not raw.strip():
        return ["*"]
    return [item.strip().rstrip("/") for item in raw.split(",") if item.strip()]


def _resolve_cors_origin(request: Request, workspace: Workspace) -> str | None:
    origin = request.headers.get("origin")
    origin_clean = origin.rstrip("/") if origin else None
    allowed = _parse_allowed_origins(workspace.allowed_origins)
    if "*" in allowed:
        return origin or "*"
    if origin_clean and origin_clean in allowed:
        return origin_clean
    return None


def _apply_workspace_cors(headers: dict[str, str], allow_origin: str | None) -> None:
    if allow_origin:
        headers["Access-Control-Allow-Origin"] = allow_origin
        headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, X-API-Key, X-Custom-Header"
        headers["Vary"] = "Origin"


def _maybe_schedule_alert(
    background_tasks: BackgroundTasks,
    workspace: Workspace,
    reason: str,
    path: str,
    request_id: str,
) -> None:
    if not workspace.alert_webhook_url:
        return
    should_send, count = should_trigger_attack_alert(
        workspace_id=workspace.id,
        threshold=workspace.alert_threshold or 10,
    )
    if should_send:
        msg = (
            f"🛡️ **CloudShield Security Alert**\n"
            f"Workspace: `{workspace.name}` (`{workspace.slug or workspace.id}`)\n"
            f"Blocked events in last 60s: **{count}** (threshold {workspace.alert_threshold})\n"
            f"Latest: `{reason}` on `{path}` (`request_id={request_id}`)"
        )
        background_tasks.add_task(send_webhook_alert, workspace.alert_webhook_url, msg)


@router.get("/internal/data")
async def gateway_legacy_internal_data(
    request: Request,
    current_user: User = Depends(get_current_user),
    db=Depends(get_db),
):
    if current_user.workspace_id is None:
        raise HTTPException(status_code=403, detail="No workspace assigned to user")
    return await gateway_internal_data(
        workspace_id=current_user.workspace_id,
        request=request,
        workspace_user=get_current_workspace_user(
            workspace_id=current_user.workspace_id,
            current_user=current_user,
            db=db,
        ),
        db=db,
    )


@router.get("/{workspace_id}/internal/data")
async def gateway_internal_data(
    workspace_id: int,
    request: Request,
    workspace_user: tuple[User, Membership] = Depends(get_current_workspace_user),
    db=Depends(get_db),
):
    current_user, membership = workspace_user

    # 1. Rate limiting (workspace-scoped)
    check_rate_limit(current_user.id, workspace_id)

    # 2. Policy check (workspace-scoped)
    resource_path = f"/{workspace_id}/internal/data"
    allowed = check_policy(
        db,
        current_user,
        resource_path,
        "GET",
        workspace_id=workspace_id,
        role=membership.role,
    )

    if not allowed:
        create_audit_log(
            db=db,
            user_id=current_user.id,
            workspace_id=workspace_id,
            resource=resource_path,
            action="GET",
            decision="DENY",
            reason="policy_denied",
        )
        raise HTTPException(
            status_code=403, detail="Access denied by security policy"
        )

    # 3. Resolve upstream and forward request
    upstream = resolve_upstream(db, workspace_id, request.url.path)

    # 4. ALLOW -> audit log (enriched with workspace_id, request_id, upstream_id)
    create_audit_log(
        db=db,
        user_id=current_user.id,
        workspace_id=workspace_id,
        upstream_id=upstream.id,
        resource=resource_path,
        action="GET",
        decision="ALLOW",
        reason="policy_allowed",
    )

    response = await forward_request("GET", upstream.url, request.url.path, request)
    return response.json()


def _lookup_workspace(identifier: str, db: Session) -> Workspace:
    workspace = db.query(Workspace).filter(Workspace.slug == identifier).first()
    if workspace is None and identifier.isdigit():
        workspace = db.query(Workspace).filter(Workspace.id == int(identifier)).first()
    if workspace is None:
        raise HTTPException(status_code=404, detail="Workspace not found")
    return workspace


@saas_router.api_route(
    "/{workspace_ref}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
)
@saas_router.api_route(
    "/{workspace_ref}/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
)
async def saas_gateway_proxy(
    workspace_ref: str,
    request: Request,
    background_tasks: BackgroundTasks,
    path: str = "",
    token: str | None = Depends(oauth2_scheme_optional),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_db),
):
    workspace = _lookup_workspace(workspace_ref, db)
    allow_origin = _resolve_cors_origin(request, workspace)
    upstream_path = f"/{path.lstrip('/')}" if path else "/"
    rid = get_current_request_id() or ""
    client_ip = get_client_ip(request)

    # Handle browser CORS preflight cleanly
    if request.method == "OPTIONS":
        if request.headers.get("origin") and allow_origin is None:
            raise HTTPException(status_code=403, detail="Origin not allowed for workspace")
        headers: dict[str, str] = {}
        _apply_workspace_cors(headers, allow_origin)
        return Response(status_code=204, headers=headers)

    # 0a. One-click Kill Switch (Maintenance Mode)
    if workspace.maintenance_mode:
        headers = {"X-CloudShield-Maintenance": "active"}
        _apply_workspace_cors(headers, allow_origin)
        return Response(
            content='{"detail":"Workspace is currently in maintenance mode"}',
            status_code=503,
            media_type="application/json",
            headers=headers,
        )

    # 0b. Mini Fail2Ban IP check (fast-reject banned IPs before auth/DB)
    if workspace.auto_ban_enabled and is_ip_banned(workspace.id, client_ip):
        raise HTTPException(
            status_code=403,
            detail="IP temporarily banned by CloudShield Fail2Ban",
        )

    # Enforce per-workspace browser Origin allowlist when Origin header is present
    if request.headers.get("origin") and allow_origin is None:
        if workspace.auto_ban_enabled:
            record_ip_failure(
                workspace.id,
                client_ip,
                threshold=workspace.auto_ban_threshold or 15,
                ban_minutes=workspace.auto_ban_minutes or 15,
            )
        _maybe_schedule_alert(background_tasks, workspace, "origin_blocked", upstream_path, rid)
        raise HTTPException(status_code=403, detail="Origin not allowed for workspace")

    # 1. Authenticate caller via X-API-Key or Bearer JWT + active workspace membership
    try:
        principal = resolve_workspace_principal(
            workspace=workspace,
            db=db,
            token=token,
            x_api_key=x_api_key,
        )
    except HTTPException as exc:
        if exc.status_code in (401, 403):
            if workspace.auto_ban_enabled:
                record_ip_failure(
                    workspace.id,
                    client_ip,
                    threshold=workspace.auto_ban_threshold or 15,
                    ban_minutes=workspace.auto_ban_minutes or 15,
                )
            create_audit_log(
                db=db,
                user_id=0,
                workspace_id=workspace.id,
                resource=upstream_path,
                action=request.method,
                decision="DENY",
                reason="auth_failed",
            )
            _maybe_schedule_alert(background_tasks, workspace, "auth_failed", upstream_path, rid)
        raise

    # 2. Enforce workspace-scoped rate limit (fail-closed 503 if Redis down)
    try:
        check_rate_limit(
            user_id=principal.user_id,
            workspace_id=workspace.id,
            limit=workspace.rate_limit_per_minute,
            subject=principal.subject_key,
        )
    except HTTPException as exc:
        if exc.status_code == 429:
            if workspace.auto_ban_enabled:
                record_ip_failure(
                    workspace.id,
                    client_ip,
                    threshold=workspace.auto_ban_threshold or 15,
                    ban_minutes=workspace.auto_ban_minutes or 15,
                )
            create_audit_log(
                db=db,
                user_id=principal.user_id,
                workspace_id=workspace.id,
                resource=upstream_path,
                action=request.method,
                decision="DENY",
                reason="rate_limit_exceeded",
            )
            _maybe_schedule_alert(background_tasks, workspace, "rate_limit_exceeded", upstream_path, rid)
        raise

    # 3. Evaluate workspace RBAC policy (supports wildcards e.g. /api/*)
    allowed = check_policy(
        db=db,
        user=principal.user,
        resource=upstream_path,
        action=request.method,
        workspace_id=workspace.id,
        role=principal.role,
    )

    if not allowed:
        if workspace.auto_ban_enabled:
            record_ip_failure(
                workspace.id,
                client_ip,
                threshold=workspace.auto_ban_threshold or 15,
                ban_minutes=workspace.auto_ban_minutes or 15,
            )
        create_audit_log(
            db=db,
            user_id=principal.user_id,
            workspace_id=workspace.id,
            resource=upstream_path,
            action=request.method,
            decision="DENY",
            reason=f"policy_denied:{principal.auth_type}",
        )
        _maybe_schedule_alert(background_tasks, workspace, "policy_denied", upstream_path, rid)
        raise HTTPException(
            status_code=403, detail="Access denied by security policy"
        )

    # 4. Check Redis GET response cache before hitting upstream
    should_forward_auth = bool(
        workspace.forward_authorization and principal.auth_type == "api_key"
    )
    use_cache = (
        bool(workspace.cache_enabled)
        and request.method == "GET"
        and "no-cache" not in (request.headers.get("cache-control") or "").lower()
    )
    cache_key = None
    if use_cache:
        auth_ctx = request.headers.get("authorization") if should_forward_auth else None
        cache_key = build_cache_key(
            workspace_id=workspace.id,
            path=upstream_path,
            query_string=request.url.query,
            role=principal.role,
            auth_header=auth_ctx,
        )
        cached = get_cached_response(cache_key)
        if cached is not None:
            create_audit_log(
                db=db,
                user_id=principal.user_id,
                workspace_id=workspace.id,
                resource=upstream_path,
                action=request.method,
                decision="ALLOW",
                reason=f"cache_hit:{principal.auth_type}",
            )
            resp_headers = {
                "Content-Type": cached["content_type"],
                "X-Cache": "HIT",
            }
            _apply_workspace_cors(resp_headers, allow_origin)
            return Response(
                content=cached["body"],
                status_code=cached["status_code"],
                headers=resp_headers,
            )

    # 5. Circuit breaker check (with automatic backup upstream failover)
    cb_ok, cb_state, retry_after = cb_allow_request(workspace.id)
    upstream_role_used = "primary"
    backup_url = (workspace.backup_upstream_url or "").strip() or None

    if not cb_ok and not backup_url:
        create_audit_log(
            db=db,
            user_id=principal.user_id,
            workspace_id=workspace.id,
            resource=upstream_path,
            action=request.method,
            decision="DENY",
            reason="circuit_breaker_open",
        )
        raise HTTPException(
            status_code=503,
            detail=f"Upstream circuit breaker is OPEN (retry in {retry_after}s)",
            headers={"Retry-After": str(retry_after), "X-Circuit-Breaker": "OPEN"},
        )

    # 6. Resolve SSRF-validated upstream & pin DNS IP to prevent rebinding TOCTOU
    upstream = resolve_upstream(db, workspace.id, upstream_path)
    target_url = upstream.url
    if not cb_ok and backup_url:
        target_url = backup_url
        upstream_role_used = "backup"
    pinned_ip = validate_and_pin_upstream(target_url)

    create_audit_log(
        db=db,
        user_id=principal.user_id,
        workspace_id=workspace.id,
        upstream_id=upstream.id,
        resource=upstream_path,
        action=request.method,
        decision="ALLOW",
        reason=f"policy_allowed:{principal.auth_type}" + (":failover" if upstream_role_used == "backup" else ""),
    )

    # 7. Sign forwarded request with HMAC-SHA256 so origin backend can verify CloudShield
    ts, signature = sign_upstream_request(
        signing_secret=workspace.signing_secret,
        method=request.method,
        path=upstream_path,
        request_id=rid,
    )
    extra_headers = {
        "X-CloudShield-Timestamp": ts,
        "X-CloudShield-Signature": signature,
        "X-CloudShield-Request-Id": rid,
        "X-CloudShield-Workspace": workspace.slug or str(workspace.id),
    }

    try:
        upstream_resp = await forward_request(
            method=request.method,
            upstream_url=target_url,
            path=upstream_path,
            request=request,
            extra_headers=extra_headers,
            query_string=request.url.query,
            forward_authorization=should_forward_auth,
            pinned_ip=pinned_ip,
        )
    except HTTPException as exc:
        if upstream_role_used == "primary" and exc.status_code in (502, 504):
            cb_record_failure(workspace.id)
            if backup_url:
                backup_pinned_ip = validate_and_pin_upstream(backup_url)
                upstream_role_used = "backup"
                upstream_resp = await forward_request(
                    method=request.method,
                    upstream_url=backup_url,
                    path=upstream_path,
                    request=request,
                    extra_headers=extra_headers,
                    query_string=request.url.query,
                    forward_authorization=should_forward_auth,
                    pinned_ip=backup_pinned_ip,
                )
            else:
                raise
        else:
            raise

    if upstream_role_used == "primary":
        if upstream_resp.status_code >= 500:
            cb_record_failure(workspace.id)
        else:
            cb_record_success(workspace.id)

    resp_headers = {
        "X-Circuit-Breaker": cb_state,
        "X-CloudShield-Upstream": upstream_role_used,
    }
    content_type = upstream_resp.headers.get("content-type", "")
    if content_type:
        resp_headers["Content-Type"] = content_type

    if use_cache and cache_key:
        stored = set_cached_response(
            workspace_id=workspace.id,
            cache_key=cache_key,
            status_code=upstream_resp.status_code,
            content_type=content_type,
            body=upstream_resp.content,
            ttl_seconds=workspace.cache_ttl_seconds or 30,
        )
        resp_headers["X-Cache"] = "MISS" if stored else "BYPASS"
    else:
        resp_headers["X-Cache"] = "BYPASS"

    _apply_workspace_cors(resp_headers, allow_origin)

    return Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        headers=resp_headers,
    )
