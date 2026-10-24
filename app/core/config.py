import os
from pydantic_settings import BaseSettings
from pydantic import ConfigDict, Field, PositiveInt

class Settings(BaseSettings):
    model_config = ConfigDict(extra='allow')
    # Proxy limits
    PROXY_CONNECT_TIMEOUT_SECONDS: PositiveInt = Field(5, description="HTTPX connect timeout")
    PROXY_READ_TIMEOUT_SECONDS: PositiveInt = Field(15, description="HTTPX read timeout")
    MAX_REQUEST_BODY_BYTES: PositiveInt = Field(2 * 1024 * 1024, description="Maximum request body size (2 MiB)")
    MAX_RESPONSE_BODY_BYTES: PositiveInt = Field(5 * 1024 * 1024, description="Maximum response body size (5 MiB)")

    # Development flag for allowing local upstreams (handled later)
    DEV_ALLOW_LOCAL_UPSTREAM: bool = Field(False, description="Allow http://localhost upstreams in dev only")

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"

# Export a singleton for easy import
settings = Settings()
