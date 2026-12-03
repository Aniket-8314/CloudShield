from sqlalchemy import Column, Integer, String, Boolean, ForeignKey
from sqlalchemy.orm import relationship

from app.core.database import Base


class Policy(Base):
    __tablename__ = "policies"

    id = Column(Integer, primary_key=True, index=True)

    name = Column(String, nullable=False)

    role = Column(String, nullable=False)

    resource = Column(String, nullable=False)

    action = Column(String, nullable=False)

    effect = Column(String, nullable=False)

    enabled = Column(Boolean, default=True)

    # Workspace scoping and deterministic ordering
    workspace_id = Column(
        Integer, ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=True, index=True
    )
    priority = Column(Integer, default=0, nullable=False, index=True)

    workspace = relationship("Workspace", back_populates="policies")
