from sqlalchemy import Boolean, Column, Integer, String, ForeignKey
from sqlalchemy.orm import relationship
from app.core.crypto import EncryptedString
from app.core.database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, default="user", nullable=False)
    token_version = Column(Integer, default=0, nullable=False)
    recovery_code_hashes = Column(String, nullable=True)
    totp_secret = Column(EncryptedString, nullable=True)
    totp_enabled = Column(Boolean, default=False, nullable=False)

    # Optional default workspace reference (for JWT "sub" workspace_id)
    workspace_id = Column(Integer, ForeignKey('workspaces.id', ondelete='SET NULL'), nullable=True, index=True)
    workspace = relationship('Workspace', back_populates='users', foreign_keys=[workspace_id])

    # Memberships linking user to multiple workspaces
    memberships = relationship('Membership', back_populates='user', cascade='all, delete-orphan')
