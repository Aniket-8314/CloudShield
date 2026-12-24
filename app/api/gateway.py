from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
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
from app.services.audit import create_audit_log
from app.services.policy_engine import check_policy
from app.services.proxy import forward_request
from app.services.rate_limiter import check_rate_limit
from app.services.signing import sign_upstream_request
from app.services.upstream_manager import resolve_upstream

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
    path: str = "",
    token: str | None = Depends(oauth2_scheme_optional),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_db),
):
    workspace = _lookup_workspace(workspace_ref, db)
    allow_origin = _resolve_cors_origin(request, workspace)

    # Handle browser CORS preflight cleanly
    if request.method == "OPTIONS":
        if request.headers.get("origin") and allow_origin is None:
            raise HTTPException(status_code=403, detail="Origin not allowed for workspace")
        headers: dict[str, str] = {}
        _apply_workspace_cors(headers, allow_origin)
        return Response(status_code=204, headers=headers)

    # Enforce per-workspace browser Origin allowlist when Origin header is present
    if request.headers.get("origin") and allow_origin is None:
        raise HTTPException(status_code=403, detail="Origin not allowed for workspace")

    # 1. Authenticate caller via X-API-Key or Bearer JWT + active workspace membership
    principal = resolve_workspace_principal(
        workspace=workspace,
        db=db,
        token=token,
        x_api_key=x_api_key,
    )

    # 2. Enforce workspace-scoped rate limit (fail-closed 503 if Redis down)
    check_rate_limit(
        user_id=principal.user_id,
        workspace_id=workspace.id,
        limit=workspace.rate_limit_per_minute,
        subject=principal.subject_key,
    )

    # 3. Evaluate workspace RBAC policy (supports wildcards e.g. /api/*)
    upstream_path = f"/{path.lstrip('/')}" if path else "/"
    allowed = check_policy(
        db=db,
        user=principal.user,
        resource=upstream_path,
        action=request.method,
        workspace_id=workspace.id,
        role=principal.role,
    )

    if not allowed:
        create_audit_log(
            db=db,
            user_id=principal.user_id,
            workspace_id=workspace.id,
            resource=upstream_path,
            action=request.method,
            decision="DENY",
            reason=f"policy_denied:{principal.auth_type}",
        )
        raise HTTPException(
            status_code=403, detail="Access denied by security policy"
        )

    # 4. Resolve SSRF-validated upstream & write ALLOW audit record
    upstream = resolve_upstream(db, workspace.id, upstream_path)
    rid = get_current_request_id() or ""
    create_audit_log(
        db=db,
        user_id=principal.user_id,
        workspace_id=workspace.id,
        upstream_id=upstream.id,
        resource=upstream_path,
        action=request.method,
        decision="ALLOW",
        reason=f"policy_allowed:{principal.auth_type}",
    )

    # 5. Sign forwarded request with HMAC-SHA256 so origin backend can verify CloudShield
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

    # Only forward inbound Authorization header when the workspace explicitly opted in
    # AND the caller authenticated to CloudShield with X-API-Key (keeps gateway JWT private).
    should_forward_auth = bool(
        workspace.forward_authorization and principal.auth_type == "api_key"
    )
    upstream_resp = await forward_request(
        method=request.method,
        upstream_url=upstream.url,
        path=upstream_path,
        request=request,
        extra_headers=extra_headers,
        query_string=request.url.query,
        forward_authorization=should_forward_auth,
    )

    resp_headers: dict[str, str] = {}
    content_type = upstream_resp.headers.get("content-type")
    if content_type:
        resp_headers["Content-Type"] = content_type
    _apply_workspace_cors(resp_headers, allow_origin)

    return Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        headers=resp_headers,
    )
