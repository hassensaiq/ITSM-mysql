"""Tier 3 Automated Remediation Playbook API routes (strictly whitelisted + audited)."""

import hmac
from datetime import timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from app.core.playbooks import REMEDIATION_PLAYBOOKS, list_playbooks
from app.core.security import log_audit_event, require_roles
from app.database import get_db
from app.models import AppSetting, Device, Ticket, TicketRemediationRun, utcnow
from app.remote_hub import remote_hub
from app.remote_relay import relay
from app.schemas.remediation import (
    PlaybookInfo,
    RemediationResultIn,
    RemediationRunIn,
    RemediationRunOut,
)

router = APIRouter(prefix="/api", tags=["remediation"])

ALLOWED_RESULT_STATUSES = {"running", "success", "failed", "timeout", "offline"}
MAX_OUTPUT_SUMMARY_LEN = 2000


@router.get("/remediation/playbooks", response_model=List[PlaybookInfo])
def get_remediation_playbooks(
    _user: Dict[str, Any] = Depends(require_roles("admin", "technician", "manager")),
):
    """Return the strictly whitelisted remediation playbooks."""
    return [PlaybookInfo(**item) for item in list_playbooks()]


@router.post("/tickets/{ticket_id}/remediations", response_model=RemediationRunOut)
async def trigger_ticket_remediation(
    request: Request,
    ticket_id: int,
    payload: RemediationRunIn,
    current_user: Dict[str, Any] = Depends(require_roles("admin", "technician")),
    db: Session = Depends(get_db),
):
    """Trigger a strictly whitelisted playbook over the target device's WebSocket agent."""
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    playbook_key = (payload.playbook_key or "").strip()
    if playbook_key not in REMEDIATION_PLAYBOOKS:
        raise HTTPException(status_code=400, detail=f"Unknown or disallowed playbook: {playbook_key}")

    resolved_device_id = payload.device_id if payload.device_id is not None else ticket.device_id
    if resolved_device_id is None:
        raise HTTPException(status_code=400, detail="No device is linked to this ticket")

    device = db.query(Device).filter(Device.id == resolved_device_id).first()
    if not device:
        raise HTTPException(status_code=400, detail="Linked device not found")

    actor_username = str(current_user.get("username") or "local_admin")[:128]
    actor_user_id = current_user.get("user_id")

    run = TicketRemediationRun(
        ticket_id=ticket.id,
        device_id=device.id,
        requested_by_user_id=actor_user_id,
        requested_by_username=actor_username,
        playbook_key=playbook_key,
        status="pending",
    )
    db.add(run)
    ticket.append_activity(
        f"Triggered remediation playbook '{REMEDIATION_PLAYBOOKS[playbook_key]['label']}' on {device.hostname} ({device.ip_address}).",
        actor=actor_username,
    )
    ticket.updated_at = utcnow()
    db.commit()
    db.refresh(run)

    log_audit_event(
        db,
        "REMEDIATION_TRIGGERED",
        user=current_user,
        request=request,
        device=device,
        resource_path=playbook_key,
        status="success",
        details={
            "ticket_id": ticket.id,
            "device_id": device.id,
            "playbook_key": playbook_key,
            "run_id": run.id,
        },
    )

    hub_session = remote_hub.get_agent(device.id)
    relay_online = bool(device.ip_address and relay.is_online(device.ip_address))

    if hub_session is None and not relay_online:
        run.status = "offline"
        run.output_summary = "No active WebSocket agent connected for device."
        run.completed_at = utcnow()
        db.commit()
        db.refresh(run)
        log_audit_event(
            db,
            "REMEDIATION_FAILED",
            user=current_user,
            request=request,
            device=device,
            resource_path=playbook_key,
            status="error",
            details={
                "ticket_id": ticket.id,
                "device_id": device.id,
                "playbook_key": playbook_key,
                "run_id": run.id,
                "reason": "agent_offline",
            },
        )
        return RemediationRunOut.model_validate(run)

    cmd = {
        "type": "RUN_PLAYBOOK",
        "run_id": run.id,
        "ticket_id": ticket.id,
        "playbook_key": playbook_key,
    }
    if hub_session is not None:
        sent = await remote_hub.send_to_agent(hub_session, cmd)
    else:
        sent = await relay.send_command_to_agent(device.ip_address, cmd)

    if not sent:
        run.status = "offline"
        run.output_summary = "Agent WebSocket connection unavailable during send."
        run.completed_at = utcnow()
        db.commit()
        db.refresh(run)
        log_audit_event(
            db,
            "REMEDIATION_FAILED",
            user=current_user,
            request=request,
            device=device,
            resource_path=playbook_key,
            status="error",
            details={
                "ticket_id": ticket.id,
                "device_id": device.id,
                "playbook_key": playbook_key,
                "run_id": run.id,
                "reason": "ws_send_failed",
            },
        )

    return RemediationRunOut.model_validate(run)


@router.post("/remediations/{run_id}/result", response_model=RemediationRunOut)
def submit_remediation_result(
    request: Request,
    run_id: int,
    payload: RemediationResultIn,
    x_agent_token: Optional[str] = Header(default=None, alias="X-Agent-Token"),
    db: Session = Depends(get_db),
):
    """Receive remediation execution result from an endpoint WebSocket agent."""
    if x_agent_token is not None:
        tok_row = db.query(AppSetting).filter(AppSetting.key == "remote_agent_token").first()
        expected = (tok_row.value if tok_row else "") or ""
        if not expected or not hmac.compare_digest(x_agent_token.strip(), expected):
            raise HTTPException(status_code=401, detail="Invalid X-Agent-Token")

    run = db.query(TicketRemediationRun).filter(TicketRemediationRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Remediation run not found")

    if run.status not in ("pending", "running"):
        raise HTTPException(status_code=409, detail="Remediation run already completed")

    norm_status = (payload.status or "failed").strip().lower()
    if norm_status not in ALLOWED_RESULT_STATUSES:
        norm_status = "failed"

    clean_summary = (payload.output_summary or "").strip()
    if len(clean_summary) > MAX_OUTPUT_SUMMARY_LEN:
        clean_summary = clean_summary[:MAX_OUTPUT_SUMMARY_LEN]

    run.status = norm_status
    run.output_summary = clean_summary or None
    run.exit_code = payload.exit_code
    run.duration_ms = payload.duration_ms
    if norm_status != "running":
        run.completed_at = utcnow()

    db.commit()
    db.refresh(run)

    if norm_status != "running":
        device = db.query(Device).filter(Device.id == run.device_id).first() if run.device_id else None
        audit_action = "REMEDIATION_COMPLETED" if norm_status == "success" else "REMEDIATION_FAILED"
        audit_status = "success" if norm_status == "success" else "error"
        log_audit_event(
            db,
            audit_action,
            actor_username=run.requested_by_username,
            request=request,
            device=device,
            resource_path=run.playbook_key,
            status=audit_status,
            details={
                "ticket_id": run.ticket_id,
                "device_id": run.device_id,
                "playbook_key": run.playbook_key,
                "run_id": run.id,
                "result_status": norm_status,
                "exit_code": run.exit_code,
                "duration_ms": run.duration_ms,
            },
        )

    return RemediationRunOut.model_validate(run)


REMEDIATION_PENDING_TIMEOUT_SECONDS = 120


def expire_stale_pending_remediations(
    db: Session,
    ticket_id: Optional[int] = None,
    max_age_seconds: int = REMEDIATION_PENDING_TIMEOUT_SECONDS,
) -> int:
    """Mark pending remediation runs older than max_age_seconds as 'timeout' and audit them."""
    now = utcnow()
    cutoff = now - timedelta(seconds=max_age_seconds)
    q = db.query(TicketRemediationRun).filter(
        TicketRemediationRun.status == "pending",
        TicketRemediationRun.created_at <= cutoff,
    )
    if ticket_id is not None:
        q = q.filter(TicketRemediationRun.ticket_id == ticket_id)
    stale = q.all()
    if not stale:
        return 0
    for run in stale:
        run.status = "timeout"
        run.output_summary = f"Timed out after {max_age_seconds}s waiting for endpoint agent result."
        run.completed_at = now
    db.commit()
    for run in stale:
        device = db.query(Device).filter(Device.id == run.device_id).first() if run.device_id else None
        log_audit_event(
            db,
            "REMEDIATION_FAILED",
            actor_username=run.requested_by_username,
            device=device,
            resource_path=run.playbook_key,
            status="error",
            details={
                "ticket_id": run.ticket_id,
                "device_id": run.device_id,
                "playbook_key": run.playbook_key,
                "run_id": run.id,
                "reason": "timeout",
            },
        )
    return len(stale)


@router.get("/tickets/{ticket_id}/remediations", response_model=List[RemediationRunOut])
def list_ticket_remediations(
    ticket_id: int,
    _user: Dict[str, Any] = Depends(require_roles("admin", "technician", "manager")),
    db: Session = Depends(get_db),
):
    """Return all remediation runs for a ticket ordered newest first."""
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    expire_stale_pending_remediations(db, ticket_id=ticket_id)

    rows = (
        db.query(TicketRemediationRun)
        .filter(TicketRemediationRun.ticket_id == ticket_id)
        .order_by(TicketRemediationRun.created_at.desc(), TicketRemediationRun.id.desc())
        .all()
    )
    return [RemediationRunOut.model_validate(r) for r in rows]


@router.post("/devices/bulk-remediation")
async def run_bulk_device_remediation(
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("admin", "technician")),
    db: Session = Depends(get_db),
):
    """Dispatch a strictly whitelisted remediation playbook to selected devices over live WebSocket agents."""
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    playbook_key = str((body or {}).get("playbook_key") or "").strip()
    if playbook_key not in REMEDIATION_PLAYBOOKS:
        raise HTTPException(status_code=400, detail=f"Unknown or disallowed playbook: {playbook_key}")

    raw_ids = (body or {}).get("device_ids") or []
    if not isinstance(raw_ids, list) or not raw_ids:
        raise HTTPException(status_code=400, detail="Select at least one PC/device")

    clean_ids: List[int] = []
    for item in raw_ids[:250]:
        try:
            iv = int(item)
            if iv > 0 and iv not in clean_ids:
                clean_ids.append(iv)
        except (TypeError, ValueError):
            continue
    if not clean_ids:
        raise HTTPException(status_code=400, detail="No valid device IDs supplied")

    devices = db.query(Device).filter(Device.id.in_(clean_ids)).all()
    dispatched = 0
    offline = 0
    results: List[Dict[str, Any]] = []

    cmd = {
        "type": "RUN_PLAYBOOK",
        "run_id": 0,
        "ticket_id": 0,
        "playbook_key": playbook_key,
    }
    for dev in devices:
        hub_session = remote_hub.get_agent(dev.id)
        relay_online = bool(dev.ip_address and relay.is_online(dev.ip_address))
        if hub_session is None and not relay_online:
            offline += 1
            results.append({"device_id": dev.id, "hostname": dev.hostname, "status": "offline"})
            continue
        if hub_session is not None:
            sent = await remote_hub.send_to_agent(hub_session, cmd)
        else:
            sent = await relay.send_command_to_agent(dev.ip_address, cmd)
        if sent:
            dispatched += 1
            results.append({"device_id": dev.id, "hostname": dev.hostname, "status": "dispatched"})
        else:
            offline += 1
            results.append({"device_id": dev.id, "hostname": dev.hostname, "status": "offline"})

    log_audit_event(
        db,
        "BULK_REMEDIATION_TRIGGERED",
        user=current_user,
        request=request,
        resource_path=playbook_key,
        status="success" if dispatched > 0 else "error",
        details={
            "playbook_key": playbook_key,
            "targeted": len(devices),
            "dispatched": dispatched,
            "offline": offline,
            "device_ids": clean_ids[:50],
        },
    )

    return {
        "ok": True,
        "playbook_key": playbook_key,
        "label": REMEDIATION_PLAYBOOKS[playbook_key]["label"],
        "targeted": len(devices),
        "dispatched": dispatched,
        "offline": offline,
        "results": results,
    }
