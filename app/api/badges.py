from html import escape

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.workspace import Workspace

router = APIRouter(prefix="/badge", tags=["Badges"])


def _badge_color(grade: str | None) -> str:
    if grade == "A":
        return "#16a34a"
    if grade == "B":
        return "#2563eb"
    if grade == "C":
        return "#d97706"
    if grade in ("D", "F"):
        return "#dc2626"
    return "#0284c7"


@router.get("/{workspace_ref}.svg")
def workspace_security_badge(workspace_ref: str, db: Session = Depends(get_db)):
    """Return an embeddable shields.io-style SVG badge for READMEs."""
    ws = db.query(Workspace).filter(Workspace.slug == workspace_ref).first()
    if ws is None and workspace_ref.isdigit():
        ws = db.query(Workspace).filter(Workspace.id == int(workspace_ref)).first()

    left_text = "CloudShield"
    if ws is None:
        right_text = "Protected"
        color = "#64748b"
    elif ws.maintenance_mode:
        right_text = "Maintenance"
        color = "#d97706"
    elif ws.last_security_grade and ws.last_security_score is not None:
        right_text = f"Grade {ws.last_security_grade} ({ws.last_security_score})"
        color = _badge_color(ws.last_security_grade)
    else:
        right_text = "Protected"
        color = _badge_color(None)

    left_w = max(84, len(left_text) * 7 + 18)
    right_w = max(86, len(right_text) * 7 + 18)
    total_w = left_w + right_w
    left_x = left_w / 2
    right_x = left_w + right_w / 2

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" role="img" aria-label="{escape(left_text)}: {escape(right_text)}">
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="{total_w}" height="20" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="{left_w}" height="20" fill="#0f172a"/>
    <rect x="{left_w}" width="{right_w}" height="20" fill="{color}"/>
    <rect width="{total_w}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="{left_x}" y="14">{escape(left_text)}</text>
    <text x="{right_x}" y="14" font-weight="600">{escape(right_text)}</text>
  </g>
</svg>"""
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-cache, max-age=60"},
    )
