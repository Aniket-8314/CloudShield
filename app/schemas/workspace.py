from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field, HttpUrl


class WorkspaceCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=64)
    slug: Optional[str] = Field(None, min_length=2, max_length=64, pattern=r"^[a-z0-9-]+$")
    allowed_origins: str = Field("*", description="Comma-separated CORS origins or '*'")
    rate_limit_per_minute: int = Field(60, ge=1, le=100000)
    forward_authorization: bool = Field(
        False,
        description="Forward inbound Authorization header to upstream (for backends with their own JWT login)",
    )


class WorkspaceUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=64)
    allowed_origins: Optional[str] = None
    rate_limit_per_minute: Optional[int] = Field(None, ge=1, le=100000)
    forward_authorization: Optional[bool] = None


class WorkspaceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    slug: Optional[str] = None
    owner_id: Optional[int] = None
    allowed_origins: Optional[str] = "*"
    rate_limit_per_minute: int
    forward_authorization: bool = False
    gateway_path: Optional[str] = None
    created_at: datetime


class WorkspaceSecretRead(BaseModel):
    workspace_id: int
    slug: Optional[str] = None
    signing_secret: str


class MembershipCreate(BaseModel):
    username: str
    role: str = Field("member", min_length=1, max_length=32)


class MembershipRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int
    workspace_id: int
    role: str
    username: Optional[str] = None
    created_at: datetime


class PolicyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    role: str = Field(..., min_length=1, max_length=32)
    resource: str = Field(..., min_length=1, max_length=255)
    action: str = Field("GET", min_length=1, max_length=16)
    effect: str = Field("ALLOW", pattern=r"^(ALLOW|DENY|allow|deny)$")
    priority: int = Field(10, ge=0, le=10000)
    enabled: bool = True


class PolicyRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    workspace_id: Optional[int] = None
    name: str
    role: str
    resource: str
    action: str
    effect: str
    priority: int
    enabled: bool


class WorkspaceUpstreamCreate(BaseModel):
    url: HttpUrl


class ApiKeyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    role: str = Field("member", min_length=1, max_length=32)
    scopes: str = Field("read,write", min_length=1, max_length=128)
    expires_in_days: Optional[int] = Field(None, ge=1, le=3650)


class ApiKeyRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    workspace_id: int
    name: str
    key_prefix: str
    role: str
    scopes: str
    is_active: bool
    expires_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None
    created_at: datetime


class ApiKeyCreatedRead(ApiKeyRead):
    raw_key: str
