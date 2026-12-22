from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict


class DeviceOut(BaseModel):
    """Serialized hardware/network asset returned by GET /api/devices."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    hostname: str
    device_type: str
    ip_address: str
    mac_address: Optional[str] = None
    vendor: Optional[str] = None
    vlan_id: Optional[int] = None
    department_location: Optional[str] = None
    os_firmware: Optional[str] = None
    os_build: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    serial_number: Optional[str] = None
    cpu_model: Optional[str] = None
    cpu_cores: Optional[int] = None
    ram_gb: Optional[float] = None
    storage_total_gb: Optional[float] = None
    storage_free_gb: Optional[float] = None
    logged_in_user: Optional[str] = None
    uptime: Optional[str] = None
    status: str
    switch_name: Optional[str] = None
    switch_port: Optional[str] = None
    switch_vlan: Optional[str] = None
    port_last_seen_at: Optional[datetime] = None
    last_checked: Optional[datetime] = None
    last_scanned: Optional[datetime] = None
    created_at: datetime
