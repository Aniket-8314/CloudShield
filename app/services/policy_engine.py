from sqlalchemy.orm import Session

from app.models.policy import Policy
from app.models.user import User


def check_policy(
    db: Session,
    user: User,
    resource: str,
    action: str,
    workspace_id: int | None = None,
    role: str | None = None,
) -> bool:
    effective_role = role or user.role
    query = db.query(Policy).filter(
        Policy.role == effective_role,
        Policy.resource == resource,
        Policy.action == action,
        Policy.enabled == True,
    )
    if workspace_id is not None:
        query = query.filter(Policy.workspace_id == workspace_id)
    else:
        query = query.filter(Policy.workspace_id.is_(None))

    policies = query.order_by(Policy.priority.desc(), Policy.id.asc()).all()

    for policy in policies:
        if policy.effect.upper() == "DENY":
            return False

        if policy.effect.upper() == "ALLOW":
            return True

    # Default deny
    return False
