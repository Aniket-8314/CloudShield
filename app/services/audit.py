from app.middleware.request_id import get_current_request_id
from app.models.audit import AuditLog


def create_audit_log(
    db,
    user_id: int,
    resource: str,
    action: str,
    decision: str,
    reason: str,
    workspace_id: int | None = None,
    request_id: str | None = None,
    upstream_id: int | None = None,
):
    resolved_request_id = request_id if request_id is not None else get_current_request_id()
    log = AuditLog(
        user_id=user_id,
        workspace_id=workspace_id,
        request_id=resolved_request_id,
        upstream_id=upstream_id,
        resource=resource,
        action=action,
        decision=decision,
        reason=reason,
    )

    db.add(log)
    db.commit()
    return log
