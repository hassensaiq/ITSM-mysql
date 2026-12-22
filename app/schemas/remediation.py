from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class PlaybookInfo(BaseModel):
    """Metadata describing a whitelisted remediation playbook."""

    key: str
    label: str
    description: str
    risk: str


class RemediationRunIn(BaseModel):
    """Request payload to trigger a whitelisted remediation playbook."""

    playbook_key: str = Field(..., min_length=1, max_length=64)
    device_id: Optional[int] = None


class RemediationResultIn(BaseModel):
    """Result payload posted back by an endpoint WebSocket agent."""

    run_id: Optional[int] = None
    status: str = Field(..., min_length=1, max_length=16)
    output_summary: Optional[str] = None
    exit_code: Optional[int] = None
    duration_ms: Optional[int] = None


class RemediationRunOut(BaseModel):
    """Serialized remediation run history item."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    ticket_id: int
    device_id: Optional[int] = None
    requested_by_user_id: Optional[int] = None
    requested_by_username: str
    playbook_key: str
    status: str
    output_summary: Optional[str] = None
    exit_code: Optional[int] = None
    duration_ms: Optional[int] = None
    created_at: datetime
    completed_at: Optional[datetime] = None
