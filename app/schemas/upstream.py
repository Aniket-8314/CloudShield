from typing import Optional
from pydantic import BaseModel, ConfigDict, Field, HttpUrl


class UpstreamBase(BaseModel):
    url: HttpUrl = Field(
        ..., description="Base URL of the upstream service (e.g., https://api.example.com)"
    )
    description: Optional[str] = Field(
        None, description="Human-readable description of the upstream"
    )


class UpstreamCreate(UpstreamBase):
    workspace_id: int = Field(
        ..., description="Identifier of the workspace owning this upstream"
    )


class UpstreamUpdate(BaseModel):
    url: Optional[HttpUrl] = None
    description: Optional[str] = None
    is_active: Optional[bool] = None


class UpstreamRead(UpstreamBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    workspace_id: int
    is_active: bool
