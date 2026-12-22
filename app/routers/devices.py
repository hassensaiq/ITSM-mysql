"""Device API & read-only SSH switch-port mapping routes."""

import asyncio
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.security import log_audit_event, require_roles
from app.database import get_db
from app.models import AppSetting, Device
from app.schemas.devices import DeviceOut
from app.security import decrypt_secret
from app.services.switch_port_sync import run_sync_switch_ports_standalone

router = APIRouter(prefix="/api", tags=["devices"])


def _load_global_creds_for_router(db: Session) -> List[tuple]:
    rows = {r.key: r.value for r in db.query(AppSetting).all()}
    creds: List[tuple] = []
    for prefix, label in [
        ("global_primary", "Global Primary (Domain Admin)"),
        ("global_secondary", "Global Fallback #1 (Local Admin)"),
        ("global_tertiary", "Global Fallback #2 (Switch / Linux SSH)"),
    ]:
        u = (rows.get(f"{prefix}_user") or "").strip()
        p = decrypt_secret(rows.get(f"{prefix}_password_enc"))
        if u and p:
            creds.append((u, p, label))
    return creds


@router.get("/devices", response_model=List[DeviceOut])
def list_devices_api(
    q: Optional[str] = Query(default=None),
    vlan_id: Optional[int] = Query(default=None),
    device_type: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician")),
    db: Session = Depends(get_db),
):
    """List network & endpoint devices including switch_name, switch_port, switch_vlan, and port_last_seen_at."""
    query = db.query(Device)
    if vlan_id is not None:
        query = query.filter(Device.vlan_id == vlan_id)
    if device_type and device_type.strip().lower() != "all":
        query = query.filter(Device.device_type == device_type.strip())
    if status and status.strip().lower() != "all":
        query = query.filter(Device.status == status.strip())
    if q and q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Device.hostname.ilike(like),
                Device.ip_address.ilike(like),
                Device.mac_address.ilike(like),
                Device.switch_name.ilike(like),
                Device.switch_port.ilike(like),
                Device.switch_vlan.ilike(like),
                Device.serial_number.ilike(like),
                Device.vendor.ilike(like),
                Device.model.ilike(like),
            )
        )
    rows = query.order_by(Device.hostname.asc(), Device.id.asc()).all()
    return [DeviceOut.model_validate(r) for r in rows]


@router.post("/devices/sync-switch-ports")
async def sync_switch_ports_endpoint(
    request: Request,
    max_macs_per_port: int = Query(default=5, ge=1, le=32),
    current_user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician")),
    db: Session = Depends(get_db),
):
    """Trigger strictly read-only SSH switch MAC-to-port mapping across all switches."""
    global_creds = _load_global_creds_for_router(db)
    summary = await asyncio.to_thread(
        run_sync_switch_ports_standalone,
        global_creds,
        max_macs_per_port,
    )
    log_audit_event(
        db,
        "SWITCH_PORTS_SYNCED",
        user=current_user,
        request=request,
        resource_path="switches:mac_table",
        status="success",
        details={
            "switches_scanned": summary.get("switches_scanned", 0),
            "devices_matched": summary.get("devices_matched", 0),
            "phones_matched": summary.get("phones_matched", 0),
            "unmatched_count": summary.get("unmatched_count", 0),
        },
    )
    return {"ok": True, **summary}
