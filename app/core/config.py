import os
from pydantic_settings import BaseSettings
from pydantic import ConfigDict, Field, PositiveInt

FORBIDDEN_NETWORKS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
]


class Settings(BaseSettings):
    model_config = ConfigDict(
        extra="allow",
        env_file=".env",
        env_file_encoding="utf-8",
    )

    ENV: str = Field(
        default_factory=lambda: os.getenv("ENV", "development"),
        description="Runtime environment (development, staging, production)",
    )
    CORS_ALLOW_ORIGINS: str = Field(
        "*",
        description="Comma-separated list of global CORS origins for management/dashboard endpoints",
    )

    # Proxy limits
    PROXY_CONNECT_TIMEOUT_SECONDS: PositiveInt = Field(
        5, description="HTTPX connect timeout"
    )
    PROXY_READ_TIMEOUT_SECONDS: PositiveInt = Field(
        60, description="HTTPX read timeout (handles Render free-tier cold starts)"
    )
    MAX_REQUEST_BODY_BYTES: PositiveInt = Field(
        6 * 1024 * 1024, description="Maximum request body size (6 MiB)"
    )
    MAX_RESPONSE_BODY_BYTES: PositiveInt = Field(
        6 * 1024 * 1024, description="Maximum response body size (6 MiB)"
    )
    DEFAULT_WORKSPACE_RATE_LIMIT: PositiveInt = Field(
        60, description="Default per-minute rate limit for new workspaces"
    )

    # Development flag for allowing local upstreams
    DEV_ALLOW_LOCAL_UPSTREAM: bool = Field(
        False, description="Allow http://localhost upstreams in dev only"
    )
    FORBIDDEN_NETWORKS: list[str] = Field(
        default_factory=lambda: list(FORBIDDEN_NETWORKS),
        description="CIDR ranges blocked for upstream SSRF protection",
    )


settings = Settings()
