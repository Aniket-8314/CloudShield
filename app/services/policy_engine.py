from fnmatch import fnmatchcase
from sqlalchemy.orm import Session

from app.models.policy import Policy
from app.models.user import User


def _resource_matches(pattern: str, resource: str) -> bool:
    if pattern == "*" or pattern == resource:
        return True
    if "*" in pattern or "?" in pattern:
        return fnmatchcase(resource, pattern)
    return False


def _action_matches(pattern: str, action: str) -> bool:
    p = pattern.upper()
    a = action.upper()
    return p == "*" or p == a


def check_policy(
    db: Session,
    user: User | None,
    resource: str,
    action: str,
    workspace_id: int | None = None,
    role: str | None = None,
) -> bool:
    effective_role = role or (user.role if user is not None else "member")
    query = db.query(Policy).filter(
        Policy.role.in_([effective_role, "*"]),
        Policy.enabled == True,
    )
    if workspace_id is not None:
        query = query.filter(Policy.workspace_id == workspace_id)
    else:
        query = query.filter(Policy.workspace_id.is_(None))

    policies = query.order_by(Policy.priority.desc(), Policy.id.asc()).all()

    for policy in policies:
        if not _action_matches(policy.action, action):
            continue
        if not _resource_matches(policy.resource, resource):
            continue
        if policy.effect.upper() == "DENY":
            return False
        if policy.effect.upper() == "ALLOW":
            return True

    # Default deny
    return False
