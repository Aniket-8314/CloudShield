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
    cache_enabled: bool = Field(False, description="Enable Redis GET response caching")
    cache_ttl_seconds: int = Field(30, ge=5, le=3600)
    alert_webhook_url: Optional[str] = Field(
        None, description="Discord or Telegram HTTPS webhook URL for attack alerts"
    )
    alert_threshold: int = Field(10, ge=2, le=1000)
    maintenance_mode: bool = False
    auto_ban_enabled: bool = False
    auto_ban_threshold: int = Field(15, ge=3, le=1000)
    auto_ban_minutes: int = Field(15, ge=1, le=1440)
    keep_alive_enabled: bool = False
    keep_alive_path: str = Field("/health", min_length=1, max_length=128)
    backup_upstream_url: Optional[str] = None


class WorkspaceUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=64)
    allowed_origins: Optional[str] = None
    rate_limit_per_minute: Optional[int] = Field(None, ge=1, le=100000)
    forward_authorization: Optional[bool] = None
    cache_enabled: Optional[bool] = None
    cache_ttl_seconds: Optional[int] = Field(None, ge=5, le=3600)
    alert_webhook_url: Optional[str] = None
    clear_alert_webhook: bool = False
    alert_threshold: Optional[int] = Field(None, ge=2, le=1000)
    maintenance_mode: Optional[bool] = None
    auto_ban_enabled: Optional[bool] = None
    auto_ban_threshold: Optional[int] = Field(None, ge=3, le=1000)
    auto_ban_minutes: Optional[int] = Field(None, ge=1, le=1440)
    keep_alive_enabled: Optional[bool] = None
    keep_alive_path: Optional[str] = Field(None, min_length=1, max_length=128)
    backup_upstream_url: Optional[str] = None


class WorkspaceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    slug: Optional[str] = None
    owner_id: Optional[int] = None
    allowed_origins: Optional[str] = "*"
    rate_limit_per_minute: int
    forward_authorization: bool = False
    cache_enabled: bool = False
    cache_ttl_seconds: int = 30
    alert_webhook_url: Optional[str] = None
    has_alert_webhook: bool = False
    alert_threshold: int = 10
    maintenance_mode: bool = False
    auto_ban_enabled: bool = False
    auto_ban_threshold: int = 15
    auto_ban_minutes: int = 15
    keep_alive_enabled: bool = False
    keep_alive_path: str = "/health"
    backup_upstream_url: Optional[str] = None
    last_security_score: Optional[int] = None
    last_security_grade: Optional[str] = None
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
