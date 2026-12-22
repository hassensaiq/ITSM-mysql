from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class TicketApiCreate(BaseModel):
    """JSON payload to create a support ticket linked to a Device and/or IP Phone."""

    title: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = None
    requester: Optional[str] = Field(default="IT Admin", max_length=120)
    department: Optional[str] = Field(default=None, max_length=100)
    source: Optional[str] = Field(default="API", max_length=60)
    category: str = Field(default="Other", max_length=50)
    priority: str = Field(default="Medium", max_length=20)
    device_id: Optional[int] = None
    ip_phone_id: Optional[int] = None
    device_name: Optional[str] = Field(default=None, max_length=120)
    ip_address: Optional[str] = Field(default=None, max_length=45)
    vlan_label: Optional[str] = Field(default=None, max_length=100)
    hardware_specs: Optional[str] = None
    assigned_to_id: Optional[int] = None
    manager_instructions: Optional[str] = None
    technician_notes: Optional[str] = None


class TicketApiUpdate(BaseModel):
    """JSON payload to update an existing ticket (including linking an IP phone)."""

    status: Optional[str] = Field(default=None, max_length=20)
    priority: Optional[str] = Field(default=None, max_length=20)
    category: Optional[str] = Field(default=None, max_length=50)
    ip_phone_id: Optional[int] = None
    device_id: Optional[int] = None
    assigned_to_id: Optional[int] = None
    manager_instructions: Optional[str] = None
    technician_notes: Optional[str] = None


class ZabbixWebhookPayload(BaseModel):
    """Incoming alert webhook payload from Zabbix."""

    event_id: str = Field(..., min_length=1, max_length=120)
    trigger_id: Optional[str] = Field(default=None, max_length=120)
    event_status: str = Field(..., min_length=1, max_length=40)
    severity: Optional[str] = Field(default="Warning", max_length=40)
    host_name: Optional[str] = Field(default=None, max_length=120)
    host_ip: Optional[str] = Field(default=None, max_length=45)
    alert_title: str = Field(..., min_length=1, max_length=200)
    alert_message: Optional[str] = None
    event_time: Optional[str] = None
    raw_data: Optional[Dict[str, Any]] = None


class DiagnosticSnapshotIn(BaseModel):
    """Point-in-time read-only diagnostic snapshot submitted by an endpoint agent."""

    device_id: Optional[int] = None
    captured_by: str = Field(default="agent_auto", max_length=40)
    status: str = Field(default="completed", max_length=20)
    cpu_percent: Optional[float] = None
    ram_used_pct: Optional[float] = None
    disk_free_gb: Optional[float] = None
    uptime_seconds: Optional[int] = None
    ip_address: Optional[str] = Field(default=None, max_length=45)
    vlan_id: Optional[int] = None
    top_processes: Optional[List[Dict[str, Any]]] = None
    recent_errors: Optional[List[Dict[str, Any]]] = None
    extra: Optional[Dict[str, Any]] = None


class DiagnosticSnapshotOut(BaseModel):
    """Serialized diagnostic snapshot returned by ticket snapshot API."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    ticket_id: int
    device_id: Optional[int] = None
    captured_by: str
    status: str
    cpu_percent: Optional[float] = None
    ram_used_pct: Optional[float] = None
    disk_free_gb: Optional[float] = None
    uptime_seconds: Optional[int] = None
    ip_address: Optional[str] = None
    vlan_id: Optional[int] = None
    top_processes: Optional[List[Dict[str, Any]]] = None
    recent_errors: Optional[List[Dict[str, Any]]] = None
    extra: Optional[Dict[str, Any]] = None
    raw_snapshot: Optional[Dict[str, Any]] = None
    created_at: datetime

    @model_validator(mode="before")
    @classmethod
    def _unpack_raw_snapshot(cls, value: Any) -> Any:
        if isinstance(value, dict):
            raw = value.get("raw_snapshot") or {}
            if isinstance(raw, dict):
                value.setdefault("top_processes", raw.get("top_processes"))
                value.setdefault("recent_errors", raw.get("recent_errors"))
                value.setdefault("extra", raw.get("extra"))
            return value

        raw = getattr(value, "raw_snapshot", None)
        if isinstance(raw, dict):
            return {
                "id": value.id,
                "ticket_id": value.ticket_id,
                "device_id": value.device_id,
                "captured_by": value.captured_by,
                "status": value.status,
                "cpu_percent": value.cpu_percent,
                "ram_used_pct": value.ram_used_pct,
                "disk_free_gb": value.disk_free_gb,
                "uptime_seconds": value.uptime_seconds,
                "ip_address": value.ip_address,
                "vlan_id": value.vlan_id,
                "top_processes": raw.get("top_processes"),
                "recent_errors": raw.get("recent_errors"),
                "extra": raw.get("extra"),
                "raw_snapshot": raw,
                "created_at": value.created_at,
            }
        return value
