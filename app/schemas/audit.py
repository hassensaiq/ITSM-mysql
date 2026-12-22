from datetime import datetime
from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict


class SecurityAuditLogOut(BaseModel):
    """Read-only serialized security audit log record."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    actor_user_id: Optional[int] = None
    actor_username: Optional[str] = None
    actor_role: Optional[str] = None
    actor_ip: Optional[str] = None
    action: str
    target_device_id: Optional[int] = None
    target_hostname: Optional[str] = None
    target_ip: Optional[str] = None
    resource_path: Optional[str] = None
    status: str
    details: Optional[Dict[str, Any]] = None
    created_at: datetime
