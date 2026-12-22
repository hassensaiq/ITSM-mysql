from datetime import datetime
from typing import Dict, Optional

from pydantic import BaseModel, ConfigDict, Field


class TicketFeedbackIn(BaseModel):
    """Experience-Level Agreement (XLA) feedback submission payload."""

    rating: int = Field(..., ge=1, le=5)
    comment: Optional[str] = Field(default=None, max_length=2000)
    submitted_by: Optional[str] = Field(default=None, max_length=128)


class TicketFeedbackOut(BaseModel):
    """Serialized ticket XLA feedback."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    ticket_id: int
    rating: int
    comment: Optional[str] = None
    submitted_by: Optional[str] = None
    created_at: datetime


class XLAAnalyticsOut(BaseModel):
    """30-day Experience-Level Agreement (XLA) analytics summary."""

    average_rating: Optional[float] = None
    total_responses: int
    distribution: Dict[str, int]
    window_days: int = 30
