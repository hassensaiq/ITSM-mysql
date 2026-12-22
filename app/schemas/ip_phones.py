import re
from datetime import datetime
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


PoEStatusType = Literal["up", "down", "unknown"]
RegistrationStatusType = Literal["online", "offline", "unregistered", "unknown"]


def normalize_mac_address(value: Optional[str]) -> Optional[str]:
    """Normalize MAC addresses to uppercase colon-separated AA:BB:CC:DD:EE:FF when 12 hex digits."""
    if value is None:
        return None
    trimmed = value.strip()
    if not trimmed:
        return ""
    hex_only = re.sub(r"[^0-9A-Fa-f]", "", trimmed)
    if len(hex_only) == 12:
        upper = hex_only.upper()
        return ":".join(upper[i : i + 2] for i in range(0, 12, 2))
    return trimmed.upper()


class IpPhoneBase(BaseModel):
    extension: str = Field(..., min_length=1, max_length=32)
    display_name: str = Field(..., min_length=1, max_length=128)
    department: Optional[str] = Field(default=None, max_length=128)
    vendor: Optional[str] = Field(default=None, max_length=64)
    model: Optional[str] = Field(default=None, max_length=64)
    serial_number: Optional[str] = Field(default=None, max_length=128)
    mac_address: str = Field(..., min_length=1, max_length=32)
    ip_address: Optional[str] = Field(default=None, max_length=45)
    voice_vlan: Optional[str] = Field(default=None, max_length=32)
    switch_name: Optional[str] = Field(default=None, max_length=128)
    switch_port: Optional[str] = Field(default=None, max_length=64)
    poe_status: Optional[str] = Field(default="unknown", max_length=32)
    registration_status: str = Field(default="unknown", max_length=32)
    last_seen_at: Optional[datetime] = None
    notes: Optional[str] = None

    @field_validator("extension")
    @classmethod
    def _validate_extension(cls, v: str) -> str:
        clean = (v or "").strip()
        if not clean:
            raise ValueError("extension must not be empty")
        return clean

    @field_validator("display_name")
    @classmethod
    def _validate_display_name(cls, v: str) -> str:
        clean = (v or "").strip()
        if not clean:
            raise ValueError("display_name must not be empty")
        return clean

    @field_validator("mac_address")
    @classmethod
    def _validate_mac(cls, v: str) -> str:
        norm = normalize_mac_address(v)
        if not norm:
            raise ValueError("mac_address must not be empty")
        return norm

    @field_validator("poe_status")
    @classmethod
    def _validate_poe(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return "unknown"
        val = v.strip().lower() or "unknown"
        return val if val in ("up", "down", "unknown") else "unknown"

    @field_validator("registration_status")
    @classmethod
    def _validate_reg(cls, v: str) -> str:
        val = (v or "").strip().lower() or "unknown"
        return val if val in ("online", "offline", "unregistered", "unknown") else "unknown"

    @field_validator("ip_address", "department", "vendor", "model", "serial_number", "voice_vlan", "switch_name", "switch_port", mode="before")
    @classmethod
    def _strip_optional(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        s = str(v).strip()
        return s or None


class IpPhoneCreate(IpPhoneBase):
    """Payload to register a new IP phone asset."""


class IpPhoneUpdate(BaseModel):
    """Payload to update an existing IP phone asset."""

    extension: Optional[str] = Field(default=None, min_length=1, max_length=32)
    display_name: Optional[str] = Field(default=None, min_length=1, max_length=128)
    department: Optional[str] = Field(default=None, max_length=128)
    vendor: Optional[str] = Field(default=None, max_length=64)
    model: Optional[str] = Field(default=None, max_length=64)
    serial_number: Optional[str] = Field(default=None, max_length=128)
    mac_address: Optional[str] = Field(default=None, min_length=1, max_length=32)
    ip_address: Optional[str] = Field(default=None, max_length=45)
    voice_vlan: Optional[str] = Field(default=None, max_length=32)
    switch_name: Optional[str] = Field(default=None, max_length=128)
    switch_port: Optional[str] = Field(default=None, max_length=64)
    poe_status: Optional[str] = Field(default=None, max_length=32)
    registration_status: Optional[str] = Field(default=None, max_length=32)
    last_seen_at: Optional[datetime] = None
    notes: Optional[str] = None

    @field_validator("extension")
    @classmethod
    def _validate_extension(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        if not clean:
            raise ValueError("extension must not be empty")
        return clean

    @field_validator("display_name")
    @classmethod
    def _validate_display_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        if not clean:
            raise ValueError("display_name must not be empty")
        return clean

    @field_validator("mac_address")
    @classmethod
    def _validate_mac(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        norm = normalize_mac_address(v)
        if not norm:
            raise ValueError("mac_address must not be empty")
        return norm

    @field_validator("poe_status")
    @classmethod
    def _validate_poe(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        val = v.strip().lower() or "unknown"
        return val if val in ("up", "down", "unknown") else "unknown"

    @field_validator("registration_status")
    @classmethod
    def _validate_reg(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        val = v.strip().lower() or "unknown"
        return val if val in ("online", "offline", "unregistered", "unknown") else "unknown"

    @field_validator("ip_address", "department", "vendor", "model", "serial_number", "voice_vlan", "switch_name", "switch_port", mode="before")
    @classmethod
    def _strip_optional(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        s = str(v).strip()
        return s or None


class IpPhoneOut(BaseModel):
    """Serialized IP phone asset."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    extension: str
    display_name: str
    department: Optional[str] = None
    vendor: Optional[str] = None
    model: Optional[str] = None
    serial_number: Optional[str] = None
    mac_address: str
    ip_address: Optional[str] = None
    voice_vlan: Optional[str] = None
    switch_name: Optional[str] = None
    switch_port: Optional[str] = None
    poe_status: Optional[str] = None
    registration_status: str
    last_seen_at: Optional[datetime] = None
    notes: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class IpPhoneLinkedTicketOut(BaseModel):
    """Compact linked ticket summary returned by GET /api/ip-phones/{phone_id}."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    ticket_code: str
    title: str
    category: str
    priority: str
    status: str
    requester: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class IpPhoneDetailOut(IpPhoneOut):
    """Detailed IP phone payload including recent linked tickets."""

    recent_tickets: List[IpPhoneLinkedTicketOut] = Field(default_factory=list)
