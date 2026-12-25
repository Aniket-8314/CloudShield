from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
import jwt
from jwt.exceptions import PyJWTError
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import ALGORITHM, SECRET_KEY
from app.models.api_key import ApiKey
from app.models.membership import Membership
from app.models.user import User
from app.models.workspace import Workspace
from app.services.signing import hash_api_key, verify_api_key_hash

SESSION_COOKIE_NAME = "cs_session"
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login", auto_error=False)
oauth2_scheme_optional = OAuth2PasswordBearer(tokenUrl="/auth/login", auto_error=False)


def _check_csrf_for_cookie(request: Request) -> None:
    """Block cross-site state-changing requests authenticated via cookie."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    origin = request.headers.get("origin") or request.headers.get("referer")
    if not origin:
        return
    origin_host = urlparse(origin).netloc.lower()
    req_host = (request.headers.get("host") or "").lower()
    if origin_host and req_host and origin_host != req_host:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-site cookie request blocked (CSRF protection)",
        )


@dataclass
class WorkspacePrincipal:
    workspace: Workspace
    user_id: int
    role: str
    auth_type: str  # "jwt" or "api_key"
    subject_key: str
    user: Optional[User] = None
    api_key: Optional[ApiKey] = None


def _decode_user_from_token(raw_token: str, db: Session) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(raw_token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("purpose") is not None:
            raise credentials_exception
        user_id = payload.get("sub")
        if user_id is None:
            raise credentials_exception
    except (PyJWTError, ValueError, TypeError):
        raise credentials_exception

    user = db.query(User).filter(User.id == int(user_id)).first()
    if user is None:
        raise credentials_exception

    # Enforce instant revocation when user clicks "Sign Out All Devices" or changes password
    token_tv = payload.get("tv")
    user_tv = int(getattr(user, "token_version", 0) or 0)
    if (token_tv is None and user_tv > 0) or (token_tv is not None and int(token_tv) != user_tv):
        raise credentials_exception

    return user


def get_current_user(
    request: Request,
    token: Optional[str] = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    used_cookie = False
    raw_token = token
    if not raw_token:
        raw_token = request.cookies.get(SESSION_COOKIE_NAME)
        used_cookie = bool(raw_token)

    if not raw_token:
        raise credentials_exception

    if used_cookie:
        _check_csrf_for_cookie(request)

    return _decode_user_from_token(raw_token, db)


def get_current_workspace_user(
    workspace_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> tuple[User, Membership]:
    """Ensure the authenticated user has an active membership in *workspace_id*."""
    membership = (
        db.query(Membership)
        .filter(
            Membership.user_id == current_user.id,
            Membership.workspace_id == workspace_id,
        )
        .first()
    )
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not a member of this workspace",
        )
    return current_user, membership


def require_workspace_admin(
    workspace_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> tuple[User, Workspace, Membership]:
    """Ensure the caller is an admin of *workspace_id* (or global admin/owner)."""
    workspace = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    if workspace is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Workspace not found"
        )
    membership = (
        db.query(Membership)
        .filter(
            Membership.user_id == current_user.id,
            Membership.workspace_id == workspace_id,
        )
        .first()
    )
    is_owner = workspace.owner_id == current_user.id
    is_ws_admin = membership is not None and membership.role == "admin"
    is_global_admin = current_user.role == "admin"
    if not (is_owner or is_ws_admin or is_global_admin):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Workspace admin privileges required",
        )
    if membership is None:
        membership = Membership(
            user_id=current_user.id, workspace_id=workspace_id, role="admin"
        )
    return current_user, workspace, membership


def resolve_workspace_principal(
    workspace: Workspace,
    db: Session,
    token: Optional[str] = None,
    x_api_key: Optional[str] = None,
) -> WorkspacePrincipal:
    """Authenticate a request to *workspace* via either ``X-API-Key`` or Bearer JWT."""
    if x_api_key:
        digest = hash_api_key(x_api_key)
        api_key = (
            db.query(ApiKey)
            .filter(
                ApiKey.key_hash == digest,
                ApiKey.workspace_id == workspace.id,
            )
            .first()
        )
        if api_key is None or not api_key.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked API key",
            )
        if not verify_api_key_hash(x_api_key, api_key.key_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key",
            )
        if api_key.expires_at is not None:
            exp = api_key.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp <= datetime.now(timezone.utc):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="API key has expired",
                )
        api_key.last_used_at = datetime.now(timezone.utc)
        db.commit()
        return WorkspacePrincipal(
            workspace=workspace,
            user_id=api_key.created_by_user_id or 0,
            role=api_key.role,
            auth_type="api_key",
            subject_key=f"key:{api_key.id}",
            api_key=api_key,
        )

    if token:
        user = _decode_user_from_token(token, db)
        membership = (
            db.query(Membership)
            .filter(
                Membership.user_id == user.id,
                Membership.workspace_id == workspace.id,
            )
            .first()
        )
        if membership is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User is not a member of this workspace",
            )
        return WorkspacePrincipal(
            workspace=workspace,
            user_id=user.id,
            role=membership.role,
            auth_type="jwt",
            subject_key=f"user:{user.id}",
            user=user,
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required (Bearer token or X-API-Key)",
        headers={"WWW-Authenticate": "Bearer"},
    )
