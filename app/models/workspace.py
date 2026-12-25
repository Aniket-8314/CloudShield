import secrets
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, func
from sqlalchemy.orm import relationship
from app.core.crypto import EncryptedString
from app.core.database import Base


class Workspace(Base):
    __tablename__ = "workspaces"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, nullable=False, index=True)
    slug = Column(String, unique=True, nullable=True, index=True)
    owner_id = Column(
        Integer,
        ForeignKey(
            "users.id",
            ondelete="SET NULL",
            use_alter=True,
            name="fk_workspace_owner",
        ),
        nullable=True,
        index=True,
    )
    allowed_origins = Column(String, nullable=True, default="*")
    signing_secret = Column(
        EncryptedString,
        nullable=False,
        default=lambda: f"whsec_{secrets.token_hex(24)}",
    )
    rate_limit_per_minute = Column(Integer, nullable=False, default=60)
    forward_authorization = Column(Boolean, nullable=False, default=False)
    cache_enabled = Column(Boolean, nullable=False, default=False)
    cache_ttl_seconds = Column(Integer, nullable=False, default=30)
    alert_webhook_url = Column(EncryptedString, nullable=True)
    alert_threshold = Column(Integer, nullable=False, default=10)
    maintenance_mode = Column(Boolean, nullable=False, default=False)
    auto_ban_enabled = Column(Boolean, nullable=False, default=False)
    auto_ban_threshold = Column(Integer, nullable=False, default=15)
    auto_ban_minutes = Column(Integer, nullable=False, default=15)
    keep_alive_enabled = Column(Boolean, nullable=False, default=False)
    keep_alive_path = Column(String, nullable=False, default="/health")
    backup_upstream_url = Column(String, nullable=True)
    last_security_score = Column(Integer, nullable=True)
    last_security_grade = Column(String, nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    users = relationship("User", back_populates="workspace", foreign_keys="User.workspace_id")
    memberships = relationship(
        "Membership", back_populates="workspace", cascade="all, delete-orphan"
    )
    upstreams = relationship(
        "Upstream", back_populates="workspace", cascade="all, delete-orphan"
    )
    policies = relationship(
        "Policy", back_populates="workspace", cascade="all, delete-orphan"
    )
    api_keys = relationship(
        "ApiKey", back_populates="workspace", cascade="all, delete-orphan"
    )
