from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey

from app.core.database import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(Integer, nullable=False)
    workspace_id = Column(
        Integer, ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=True, index=True
    )
    request_id = Column(String, nullable=True, index=True)
    upstream_id = Column(
        Integer, ForeignKey("upstreams.id", ondelete="SET NULL"), nullable=True, index=True
    )
    resource = Column(String, nullable=False)
    action = Column(String, nullable=False)

    decision = Column(String, nullable=False)
    reason = Column(String, nullable=False)

    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))
