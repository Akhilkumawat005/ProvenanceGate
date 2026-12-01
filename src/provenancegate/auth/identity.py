from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ClearanceLevel = Literal["public", "internal", "confidential", "restricted"]
TrustLevel = Literal["trusted", "internal", "untrusted"]


class RequestContext(BaseModel):
    """Verified, immutable caller identity passed into Layers 1-3."""

    model_config = ConfigDict(frozen=True)

    user_id: str = Field(min_length=1)
    role: str = Field(min_length=1)
    department: str = Field(min_length=1)
    max_clearance: ClearanceLevel
    agent_scope: frozenset[str] = Field(default_factory=frozenset)
    tool_permissions: frozenset[str] | None = None