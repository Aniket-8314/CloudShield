from fastapi import APIRouter, Depends, HTTPException, Request

from app.core.auth import get_current_user, get_current_workspace_user
from app.core.database import get_db
from app.models.membership import Membership
from app.models.user import User
from app.services.audit import create_audit_log
from app.services.policy_engine import check_policy
from app.services.proxy import forward_request
from app.services.rate_limiter import check_rate_limit
from app.services.upstream_manager import resolve_upstream

router = APIRouter(prefix="/gateway", tags=["Gateway"])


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
