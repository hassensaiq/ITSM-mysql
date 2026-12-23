"""Integration routes: Zabbix alert-to-ticket webhook & endpoint diagnostic snapshots."""

import hmac
import logging
import os
from datetime import timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.database import SessionLocal, get_db
from app.core.security import require_roles
from app.models import Device, IpPhone, TeamMember, Ticket, TicketDiagnosticSnapshot, TicketExternalEvent, utcnow
from app.remote_hub import remote_hub
from app.remote_relay import relay
from app.schemas.integrations import (
    DiagnosticSnapshotIn,
    DiagnosticSnapshotOut,
    TicketApiCreate,
    TicketApiUpdate,
    ZabbixWebhookPayload,
)

logger = logging.getLogger("nettrack.integrations")

router = APIRouter(prefix="/api", tags=["integrations"])

ZABBIX_SEVERITY_MAP: Dict[str, str] = {
    "disaster": "Critical",
    "high": "High",
    "average": "Medium",
    "warning": "Low",
    "information": "Low",
    "not classified": "Low",
}


def _next_ticket_code(db: Session) -> str:
    last_ticket = db.query(Ticket).order_by(Ticket.id.desc()).first()
    next_num = 1001 if not last_ticket else 1000 + last_ticket.id + 1
    while db.query(Ticket).filter(Ticket.ticket_code == f"TCK-{next_num}").first():
        next_num += 1
    return f"TCK-{next_num}"


def _map_zabbix_severity(severity: Optional[str]) -> str:
    key = (severity or "").strip().lower()
    return ZABBIX_SEVERITY_MAP.get(key, "Low")


def _normalize_event_status(raw_status: str) -> str:
    val = (raw_status or "").strip().upper()
    if val in ("RESOLVED", "OK"):
        return "RESOLVED"
    if val == "UPDATE":
        return "UPDATE"
    return "PROBLEM"


def _match_device(db: Session, host_ip: Optional[str], host_name: Optional[str]) -> Optional[Device]:
    clean_ip = (host_ip or "").strip()
    if clean_ip:
        dev = (
            db.query(Device)
            .options(joinedload(Device.vlan))
            .filter(Device.ip_address == clean_ip)
            .first()
        )
        if dev is not None:
            return dev

    clean_name = (host_name or "").strip()
    if clean_name:
        dev = (
            db.query(Device)
            .options(joinedload(Device.vlan))
            .filter(Device.hostname.ilike(clean_name))
            .first()
        )
        if dev is not None:
            return dev
    return None


def _match_ip_phone(db: Session, host_ip: Optional[str], host_name: Optional[str]) -> Optional[IpPhone]:
    clean_ip = (host_ip or "").strip()
    if clean_ip:
        phone = db.query(IpPhone).filter(IpPhone.ip_address == clean_ip).first()
        if phone is not None:
            return phone

    clean_name = (host_name or "").strip()
    if clean_name:
        ext_candidate = clean_name[4:].strip() if clean_name.lower().startswith("ext ") else clean_name
        phone = db.query(IpPhone).filter(IpPhone.extension == ext_candidate).first()
        if phone is not None:
            return phone
        phone = db.query(IpPhone).filter(IpPhone.display_name.ilike(clean_name)).first()
        if phone is not None:
            return phone
    return None


async def request_agent_snapshot(ticket_id: int, device_id: int) -> None:
    """Request a read-only point-in-time diagnostic snapshot over the active WebSocket agent.

    If no WebSocket agent is currently connected for the device, records a snapshot row
    with status='offline'.
    """
    db = SessionLocal()
    try:
        ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
        if not ticket:
            return

        dev = (
            db.query(Device)
            .options(joinedload(Device.vlan))
            .filter(Device.id == device_id)
            .first()
        )
        vlan_tag = dev.vlan.vlan_id if (dev and dev.vlan) else None
        ip_addr = dev.ip_address if dev else ticket.ip_address

        hub_session = remote_hub.get_agent(device_id)
        relay_online = bool(dev and dev.ip_address and relay.is_online(dev.ip_address))

        if hub_session is None and not relay_online:
            db.add(
                TicketDiagnosticSnapshot(
                    ticket_id=ticket_id,
                    device_id=device_id,
                    captured_by="agent_auto",
                    status="offline",
                    ip_address=ip_addr,
                    vlan_id=vlan_tag,
                    raw_snapshot={"reason": "No active WebSocket agent connected for device."},
                )
            )
            db.commit()
            return

        pending = TicketDiagnosticSnapshot(
            ticket_id=ticket_id,
            device_id=device_id,
            captured_by="agent_auto",
            status="pending",
            ip_address=ip_addr,
            vlan_id=vlan_tag,
        )
        db.add(pending)
        db.commit()
        db.refresh(pending)

        cmd = {"type": "CAPTURE_SNAPSHOT", "ticket_id": ticket_id}
        if hub_session is not None:
            sent = await remote_hub.send_to_agent(hub_session, cmd)
        else:
            sent = await relay.send_command_to_agent(dev.ip_address, cmd)

        if not sent:
            pending.status = "offline"
            pending.raw_snapshot = {"reason": "Agent WebSocket connection unavailable during send."}
            db.commit()
    except Exception as exc:
        logger.warning("request_agent_snapshot failed for ticket=%s device=%s: %s", ticket_id, device_id, exc)
    finally:
        db.close()


def _apply_existing_event_update(
    db: Session,
    ext_event: TicketExternalEvent,
    payload: ZabbixWebhookPayload,
    norm_status: str,
    payload_dict: Dict[str, Any],
) -> Dict[str, Any]:
    now = utcnow()
    ext_event.event_status = norm_status
    ext_event.last_payload = payload_dict
    if payload.severity:
        ext_event.severity = payload.severity
    if payload.trigger_id:
        ext_event.trigger_id = payload.trigger_id
    ext_event.updated_at = now

    ticket = db.query(Ticket).filter(Ticket.id == ext_event.ticket_id).first()
    action = "updated"
    if ticket:
        if norm_status == "RESOLVED":
            action = "resolved"
            if ticket.status != "Resolved":
                ticket.status = "Resolved"
                ticket.append_activity(
                    f"Auto-resolved by Zabbix event {payload.event_id}: {payload.alert_title}",
                    actor="Zabbix Webhook",
                )
            else:
                ticket.append_activity(
                    f"Zabbix confirmed RESOLVED for event {payload.event_id}.",
                    actor="Zabbix Webhook",
                )
        else:
            ticket.append_activity(
                f"Zabbix event {payload.event_id} updated ({norm_status}): {payload.alert_title}",
                actor="Zabbix Webhook",
            )
        ticket.updated_at = now

    db.commit()
    return {
        "ok": True,
        "action": action,
        "ticket_id": ticket.id if ticket else ext_event.ticket_id,
        "ticket_code": ticket.ticket_code if ticket else None,
        "external_event_id": ext_event.external_event_id,
        "event_status": ext_event.event_status,
    }


@router.post("/webhooks/zabbix")
def receive_zabbix_webhook(
    payload: ZabbixWebhookPayload,
    background_tasks: BackgroundTasks,
    x_zabbix_token: Optional[str] = Header(default=None, alias="X-Zabbix-Token"),
    db: Session = Depends(get_db),
):
    """Idempotent Zabbix alert-to-ticket webhook with auto-resolve and diagnostic snapshot trigger."""
    expected_secret = os.getenv("ZABBIX_WEBHOOK_SECRET", "")
    if (
        not expected_secret
        or not x_zabbix_token
        or not hmac.compare_digest(x_zabbix_token, expected_secret)
    ):
        raise HTTPException(status_code=401, detail="Invalid or missing X-Zabbix-Token")

    norm_status = _normalize_event_status(payload.event_status)
    payload_dict = payload.model_dump(mode="json")

    existing = (
        db.query(TicketExternalEvent)
        .filter(
            TicketExternalEvent.source == "zabbix",
            TicketExternalEvent.external_event_id == payload.event_id,
        )
        .first()
    )
    if existing is not None:
        return _apply_existing_event_update(db, existing, payload, norm_status, payload_dict)

    dev = _match_device(db, payload.host_ip, payload.host_name)
    phone = None if dev is not None else _match_ip_phone(db, payload.host_ip, payload.host_name)
    priority = _map_zabbix_severity(payload.severity)
    if dev is not None:
        vlan_label = f"VLAN {dev.vlan.vlan_id} - {dev.vlan.name}" if (dev and dev.vlan) else None
        resolved_device_name = dev.hostname
        resolved_ip = dev.ip_address
        resolved_specs = dev.hardware_summary
        resolved_dept = "IT"
    elif phone is not None:
        vlan_label = f"Voice VLAN {phone.voice_vlan}" if phone.voice_vlan else None
        resolved_device_name = f"Ext {phone.extension} — {phone.display_name}"
        resolved_ip = phone.ip_address or (payload.host_ip.strip() if payload.host_ip else None)
        resolved_specs = phone.summary_line
        resolved_dept = phone.department or "IT"
    else:
        vlan_label = None
        resolved_device_name = payload.host_name.strip() if payload.host_name else None
        resolved_ip = payload.host_ip.strip() if payload.host_ip else None
        resolved_specs = None
        resolved_dept = "IT"

    description_parts = [p for p in [payload.alert_message, f"Zabbix Event ID: {payload.event_id}" + (f" | Time: {payload.event_time}" if payload.event_time else "")] if p]

    ticket = Ticket(
        ticket_code=_next_ticket_code(db),
        device_id=dev.id if dev else None,
        ip_phone_id=phone.id if phone else None,
        device_name=resolved_device_name,
        ip_address=resolved_ip,
        vlan_label=vlan_label,
        hardware_specs=resolved_specs,
        title=payload.alert_title.strip()[:200],
        description="\n".join(description_parts) if description_parts else None,
        requester="Zabbix Monitoring",
        department=resolved_dept,
        source="Zabbix Webhook",
        category="No Dial Tone" if phone is not None else "Network / Internet",
        priority=priority,
        status="Resolved" if norm_status == "RESOLVED" else "Open",
    )
    ticket.append_activity(
        f"Created from Zabbix alert ({payload.severity or 'Warning'}, {norm_status}) — Event {payload.event_id}"
        + (f" on {ticket.device_name} ({ticket.ip_address})" if ticket.device_name else ""),
        actor="Zabbix Webhook",
    )

    try:
        db.add(ticket)
        db.flush()
        ext_event = TicketExternalEvent(
            ticket_id=ticket.id,
            source="zabbix",
            external_event_id=payload.event_id,
            trigger_id=payload.trigger_id,
            severity=payload.severity,
            event_status=norm_status,
            last_payload=payload_dict,
        )
        db.add(ext_event)
        db.commit()
        db.refresh(ticket)
    except IntegrityError:
        db.rollback()
        existing = (
            db.query(TicketExternalEvent)
            .filter(
                TicketExternalEvent.source == "zabbix",
                TicketExternalEvent.external_event_id == payload.event_id,
            )
            .first()
        )
        if existing is not None:
            return _apply_existing_event_update(db, existing, payload, norm_status, payload_dict)
        raise

    if dev is not None and norm_status == "PROBLEM":
        background_tasks.add_task(request_agent_snapshot, ticket.id, dev.id)

    return {
        "ok": True,
        "action": "created",
        "ticket_id": ticket.id,
        "ticket_code": ticket.ticket_code,
        "external_event_id": payload.event_id,
        "event_status": norm_status,
        "device_id": dev.id if dev else None,
        "ip_phone_id": phone.id if phone else None,
    }


@router.post("/tickets/{ticket_id}/snapshots", response_model=DiagnosticSnapshotOut)
def create_ticket_snapshot(
    ticket_id: int,
    payload: DiagnosticSnapshotIn,
    db: Session = Depends(get_db),
):
    """Save an incoming point-in-time diagnostic snapshot linked to a ticket."""
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    resolved_device_id = payload.device_id if payload.device_id is not None else ticket.device_id
    dev: Optional[Device] = None
    if resolved_device_id is not None:
        dev = (
            db.query(Device)
            .options(joinedload(Device.vlan))
            .filter(Device.id == resolved_device_id)
            .first()
        )
        if dev is None:
            resolved_device_id = None

    resolved_vlan = (
        payload.vlan_id
        if payload.vlan_id is not None
        else (dev.vlan.vlan_id if (dev and dev.vlan) else None)
    )
    resolved_ip = (
        (payload.ip_address or "").strip()
        or (dev.ip_address if dev else None)
        or ticket.ip_address
    )
    raw_snapshot = {
        "top_processes": payload.top_processes or [],
        "recent_errors": payload.recent_errors or [],
        "extra": payload.extra or {},
    }

    pending_row = (
        db.query(TicketDiagnosticSnapshot)
        .filter(
            TicketDiagnosticSnapshot.ticket_id == ticket_id,
            TicketDiagnosticSnapshot.status == "pending",
        )
        .order_by(TicketDiagnosticSnapshot.created_at.desc(), TicketDiagnosticSnapshot.id.desc())
        .first()
    )

    if pending_row is not None:
        pending_row.device_id = resolved_device_id
        pending_row.captured_by = payload.captured_by or pending_row.captured_by
        pending_row.status = payload.status or "completed"
        pending_row.cpu_percent = payload.cpu_percent
        pending_row.ram_used_pct = payload.ram_used_pct
        pending_row.disk_free_gb = payload.disk_free_gb
        pending_row.uptime_seconds = payload.uptime_seconds
        pending_row.ip_address = resolved_ip
        pending_row.vlan_id = resolved_vlan
        pending_row.raw_snapshot = raw_snapshot
        snap = pending_row
    else:
        snap = TicketDiagnosticSnapshot(
            ticket_id=ticket_id,
            device_id=resolved_device_id,
            captured_by=payload.captured_by or "agent_auto",
            status=payload.status or "completed",
            cpu_percent=payload.cpu_percent,
            ram_used_pct=payload.ram_used_pct,
            disk_free_gb=payload.disk_free_gb,
            uptime_seconds=payload.uptime_seconds,
            ip_address=resolved_ip,
            vlan_id=resolved_vlan,
            raw_snapshot=raw_snapshot,
        )
        db.add(snap)

    db.commit()
    db.refresh(snap)
    return DiagnosticSnapshotOut.model_validate(snap)


SNAPSHOT_PENDING_TIMEOUT_SECONDS = 120


def expire_stale_pending_snapshots(
    db: Session,
    ticket_id: Optional[int] = None,
    max_age_seconds: int = SNAPSHOT_PENDING_TIMEOUT_SECONDS,
) -> int:
    """Mark pending diagnostic snapshots older than max_age_seconds as 'timeout'."""
    cutoff = utcnow() - timedelta(seconds=max_age_seconds)
    q = db.query(TicketDiagnosticSnapshot).filter(
        TicketDiagnosticSnapshot.status == "pending",
        TicketDiagnosticSnapshot.created_at <= cutoff,
    )
    if ticket_id is not None:
        q = q.filter(TicketDiagnosticSnapshot.ticket_id == ticket_id)
    stale = q.all()
    if not stale:
        return 0
    for row in stale:
        row.status = "timeout"
        row.raw_snapshot = {
            **(row.raw_snapshot if isinstance(row.raw_snapshot, dict) else {}),
            "reason": f"Timed out after {max_age_seconds}s waiting for endpoint agent snapshot.",
        }
    db.commit()
    return len(stale)


@router.get("/tickets/{ticket_id}/snapshots", response_model=List[DiagnosticSnapshotOut])
def list_ticket_snapshots(
    ticket_id: int,
    db: Session = Depends(get_db),
):
    """Return all diagnostic snapshots for a ticket ordered newest first."""
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    expire_stale_pending_snapshots(db, ticket_id=ticket_id)

    rows = (
        db.query(TicketDiagnosticSnapshot)
        .filter(TicketDiagnosticSnapshot.ticket_id == ticket_id)
        .order_by(TicketDiagnosticSnapshot.created_at.desc(), TicketDiagnosticSnapshot.id.desc())
        .all()
    )
    return [DiagnosticSnapshotOut.model_validate(row) for row in rows]


@router.post("/tickets/{ticket_id}/snapshots/capture")
async def trigger_ticket_snapshot_capture(
    ticket_id: int,
    _user: Dict[str, Any] = Depends(require_roles("admin", "technician")),
    db: Session = Depends(get_db),
):
    """On-demand trigger to capture a fresh read-only diagnostic snapshot for a ticket's device."""
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")
    if not ticket.device_id:
        raise HTTPException(status_code=400, detail="No device linked to ticket")
    await request_agent_snapshot(ticket.id, ticket.device_id)
    return {"ok": True, "ticket_id": ticket.id, "device_id": ticket.device_id}


def _serialize_ticket_api(ticket: Ticket) -> Dict[str, Any]:
    return {
        "id": ticket.id,
        "ticket_code": ticket.ticket_code,
        "device_id": ticket.device_id,
        "ip_phone_id": ticket.ip_phone_id,
        "device_name": ticket.device_name,
        "ip_address": ticket.ip_address,
        "vlan_label": ticket.vlan_label,
        "hardware_specs": ticket.hardware_specs,
        "title": ticket.title,
        "description": ticket.description,
        "requester": ticket.requester,
        "department": ticket.department,
        "source": ticket.source,
        "category": ticket.category,
        "priority": ticket.priority,
        "status": ticket.status,
        "assigned_to_id": ticket.assigned_to_id,
        "created_at": ticket.created_at.isoformat() if ticket.created_at else None,
        "updated_at": ticket.updated_at.isoformat() if ticket.updated_at else None,
    }


@router.post("/tickets", status_code=201)
def create_ticket_api(
    payload: TicketApiCreate,
    background_tasks: BackgroundTasks,
    current_user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician")),
    db: Session = Depends(get_db),
):
    """Create a support ticket via JSON API with optional Device or IP Phone linking."""
    dev: Optional[Device] = None
    if payload.device_id is not None:
        dev = (
            db.query(Device)
            .options(joinedload(Device.vlan))
            .filter(Device.id == payload.device_id)
            .first()
        )
        if dev is None:
            raise HTTPException(status_code=404, detail="Device not found")

    phone: Optional[IpPhone] = None
    if payload.ip_phone_id is not None:
        phone = db.query(IpPhone).filter(IpPhone.id == payload.ip_phone_id).first()
        if phone is None:
            raise HTTPException(status_code=404, detail="IP phone not found")

    member: Optional[TeamMember] = None
    if payload.assigned_to_id is not None:
        member = db.query(TeamMember).filter(TeamMember.id == payload.assigned_to_id).first()
        if member is None:
            raise HTTPException(status_code=404, detail="Assigned technician not found")

    if dev is not None:
        resolved_name = payload.device_name or dev.hostname
        resolved_ip = payload.ip_address or dev.ip_address
        resolved_vlan = payload.vlan_label or (f"VLAN {dev.vlan.vlan_id} - {dev.vlan.name}" if dev.vlan else None)
        resolved_specs = payload.hardware_specs or dev.hardware_summary or None
        resolved_dept = payload.department or "IT"
    elif phone is not None:
        resolved_name = payload.device_name or f"Ext {phone.extension} — {phone.display_name}"
        resolved_ip = payload.ip_address or phone.ip_address
        resolved_vlan = payload.vlan_label or (f"Voice VLAN {phone.voice_vlan}" if phone.voice_vlan else None)
        resolved_specs = payload.hardware_specs or phone.summary_line
        resolved_dept = payload.department or phone.department or "IT"
    else:
        resolved_name = (payload.device_name or "").strip() or None
        resolved_ip = (payload.ip_address or "").strip() or None
        resolved_vlan = (payload.vlan_label or "").strip() or None
        resolved_specs = (payload.hardware_specs or "").strip() or None
        resolved_dept = payload.department or "IT"

    now_ts = utcnow()
    actor = current_user.get("full_name") or current_user.get("username") or "API"
    ticket = Ticket(
        ticket_code=_next_ticket_code(db),
        device_id=dev.id if dev else None,
        ip_phone_id=phone.id if phone else None,
        device_name=resolved_name,
        ip_address=resolved_ip,
        vlan_label=resolved_vlan,
        hardware_specs=resolved_specs,
        title=payload.title.strip(),
        description=payload.description.strip() if payload.description else None,
        requester=(payload.requester or actor).strip(),
        department=resolved_dept,
        source=(payload.source or "API").strip(),
        category=payload.category,
        priority=payload.priority,
        status="Assigned" if member else "Open",
        assigned_to_id=member.id if member else None,
        assigned_at=now_ts if member else None,
        manager_instructions=payload.manager_instructions.strip() if payload.manager_instructions else None,
        technician_notes=payload.technician_notes.strip() if payload.technician_notes else None,
    )
    ticket.append_activity(
        f"Ticket created via {ticket.source} ({ticket.priority} priority)"
        + (f" for {resolved_name}" if resolved_name else ""),
        actor=actor,
    )
    db.add(ticket)
    db.commit()
    db.refresh(ticket)

    # Never trigger PC WebSocket diagnostic snapshot for ip_phone_id-only tickets
    if ticket.device_id:
        background_tasks.add_task(request_agent_snapshot, ticket.id, ticket.device_id)

    return _serialize_ticket_api(ticket)


@router.patch("/tickets/{ticket_id}")
@router.put("/tickets/{ticket_id}")
def update_ticket_api(
    ticket_id: int,
    payload: TicketApiUpdate,
    current_user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician")),
    db: Session = Depends(get_db),
):
    """Update a support ticket (including linking or unlinking an IP phone)."""
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    updates = payload.model_dump(exclude_unset=True)
    if "ip_phone_id" in updates:
        pid = updates["ip_phone_id"]
        if pid is None:
            ticket.ip_phone_id = None
        else:
            phone = db.query(IpPhone).filter(IpPhone.id == pid).first()
            if not phone:
                raise HTTPException(status_code=404, detail="IP phone not found")
            ticket.ip_phone_id = phone.id
            if not ticket.device_id:
                ticket.device_name = f"Ext {phone.extension} — {phone.display_name}"
                ticket.ip_address = phone.ip_address
                ticket.vlan_label = f"Voice VLAN {phone.voice_vlan}" if phone.voice_vlan else None
                ticket.hardware_specs = phone.summary_line
    if "device_id" in updates:
        did = updates["device_id"]
        if did is None:
            ticket.device_id = None
        else:
            dev = db.query(Device).filter(Device.id == did).first()
            if not dev:
                raise HTTPException(status_code=404, detail="Device not found")
            ticket.device_id = dev.id
    if "status" in updates and updates["status"]:
        ticket.status = updates["status"]
    if "priority" in updates and updates["priority"]:
        ticket.priority = updates["priority"]
    if "category" in updates and updates["category"]:
        ticket.category = updates["category"]
    if "assigned_to_id" in updates:
        aid = updates["assigned_to_id"]
        if aid is None:
            ticket.assigned_to_id = None
            ticket.assigned_at = None
        else:
            member = db.query(TeamMember).filter(TeamMember.id == aid).first()
            if not member:
                raise HTTPException(status_code=404, detail="Assigned technician not found")
            ticket.assigned_to_id = member.id
            ticket.assigned_at = utcnow()
    if "manager_instructions" in updates:
        ticket.manager_instructions = updates["manager_instructions"]
    if "technician_notes" in updates:
        ticket.technician_notes = updates["technician_notes"]

    ticket.updated_at = utcnow()
    actor = current_user.get("full_name") or current_user.get("username") or "API"
    ticket.append_activity("Ticket updated via API", actor=actor)
    db.commit()
    db.refresh(ticket)
    return _serialize_ticket_api(ticket)
