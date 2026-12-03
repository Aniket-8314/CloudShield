from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.core.database import get_db
from app.models.upstream import Upstream
from app.schemas.upstream import UpstreamCreate, UpstreamRead, UpstreamUpdate
from app.services.upstream_manager import validate_upstream_url

router = APIRouter(prefix="/admin/upstreams", tags=["Upstreams"])


def get_current_admin_user(current_user=Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required"
        )
    return current_user


@router.post("/", response_model=UpstreamRead, status_code=status.HTTP_201_CREATED)
def create_upstream(
    payload: UpstreamCreate,
    db: Session = Depends(get_db),
    admin=Depends(get_current_admin_user),
):
    url_str = str(payload.url)
    validate_upstream_url(url_str)
    upstream = Upstream(
        workspace_id=payload.workspace_id,
        url=url_str,
        is_active=True,
    )
    db.add(upstream)
    db.commit()
    db.refresh(upstream)
    return upstream


@router.get("/", response_model=list[UpstreamRead])
def list_upstreams(
    db: Session = Depends(get_db),
    admin=Depends(get_current_admin_user),
):
    return db.query(Upstream).filter(Upstream.is_active.is_(True)).all()


@router.get("/{upstream_id}", response_model=UpstreamRead)
def get_upstream(
    upstream_id: int,
    db: Session = Depends(get_db),
    admin=Depends(get_current_admin_user),
):
    upstream = (
        db.query(Upstream)
        .filter(Upstream.id == upstream_id, Upstream.is_active.is_(True))
        .first()
    )
    if not upstream:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Upstream not found"
        )
    return upstream


@router.put("/{upstream_id}", response_model=UpstreamRead)
def update_upstream(
    upstream_id: int,
    payload: UpstreamUpdate,
    db: Session = Depends(get_db),
    admin=Depends(get_current_admin_user),
):
    upstream = (
        db.query(Upstream)
        .filter(Upstream.id == upstream_id, Upstream.is_active.is_(True))
        .first()
    )
    if not upstream:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Upstream not found"
        )
    if payload.url is not None:
        url_str = str(payload.url)
        validate_upstream_url(url_str)
        upstream.url = url_str
    if payload.description is not None and hasattr(upstream, "description"):
        setattr(upstream, "description", payload.description)
    if payload.is_active is not None:
        upstream.is_active = payload.is_active
    db.commit()
    db.refresh(upstream)
    return upstream


@router.delete("/{upstream_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_upstream(
    upstream_id: int,
    db: Session = Depends(get_db),
    admin=Depends(get_current_admin_user),
):
    upstream = (
        db.query(Upstream)
        .filter(Upstream.id == upstream_id, Upstream.is_active.is_(True))
        .first()
    )
    if not upstream:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Upstream not found"
        )
    upstream.is_active = False
    db.commit()
    return None
