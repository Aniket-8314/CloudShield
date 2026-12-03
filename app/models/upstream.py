from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey, Index
from sqlalchemy.orm import relationship
import datetime
from app.core.database import Base

class Upstream(Base):
    __tablename__ = "upstreams"

    id = Column(Integer, primary_key=True, index=True)
    workspace_id = Column(Integer, ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    url = Column(String, nullable=False, unique=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow, nullable=False)

    # optional relationship back to workspace
    workspace = relationship("Workspace", back_populates="upstreams")

    __table_args__ = (
        Index("ix_upstreams_workspace_active", "workspace_id", "is_active"),
    )
