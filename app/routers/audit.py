"""Read-only Security Audit Log API endpoints (append-only; no UPDATE or DELETE routes)."""

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Query as SAQuery, Session

from app.core.security import require_roles
from app.database import get_db
from app.models import SecurityAuditLog
from app.schemas.audit import SecurityAuditLogOut

router = APIRouter(prefix="/api", tags=["audit"])


def _parse_iso_dt(raw: Optional[str], end_of_day_if_date: bool = False) -> Optional[datetime]:
    val = (raw or "").strip()
    if not val:
        return None
    try:
        if len(val) == 10 and val[4] == "-" and val[7] == "-":
            dt = datetime.strptime(val, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if end_of_day_if_date:
                dt = dt + timedelta(days=1) - timedelta(microseconds=1)
            return dt
        parsed = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        return None


def build_audit_log_query(
    db: Session,
    action: Optional[str] = None,
    actor_username: Optional[str] = None,
    target_device_id: Optional[int] = None,
    status: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
) -> SAQuery:
    q = db.query(SecurityAuditLog)
    if action and action.strip():
        q = q.filter(SecurityAuditLog.action == action.strip())
    if actor_username and actor_username.strip():
        q = q.filter(SecurityAuditLog.actor_username.ilike(f"%{actor_username.strip()}%"))
    if target_device_id is not None:
        q = q.filter(SecurityAuditLog.target_device_id == target_device_id)
    if status and status.strip():
        q = q.filter(SecurityAuditLog.status == status.strip().lower())

    dt_from = _parse_iso_dt(date_from, end_of_day_if_date=False)
    if dt_from is not None:
        q = q.filter(SecurityAuditLog.created_at >= dt_from)

    dt_to = _parse_iso_dt(date_to, end_of_day_if_date=True)
    if dt_to is not None:
        q = q.filter(SecurityAuditLog.created_at <= dt_to)

    return q.order_by(SecurityAuditLog.created_at.desc(), SecurityAuditLog.id.desc())


@router.get("/audit-logs", response_model=List[SecurityAuditLogOut])
def list_audit_logs(
    action: Optional[str] = Query(default=None),
    actor_username: Optional[str] = Query(default=None),
    target_device_id: Optional[int] = Query(default=None),
    status: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _user: Dict[str, Any] = Depends(require_roles("admin", "manager")),
    db: Session = Depends(get_db),
):
    """List immutable security audit logs newest-first (Admin & Manager only)."""
    q = build_audit_log_query(
        db,
        action=action,
        actor_username=actor_username,
        target_device_id=target_device_id,
        status=status,
        date_from=date_from,
        date_to=date_to,
    )
    rows = q.offset(offset).limit(limit).all()
    return [SecurityAuditLogOut.model_validate(r) for r in rows]


@router.get("/audit-logs/export")
def export_audit_logs_csv(
    action: Optional[str] = Query(default=None),
    actor_username: Optional[str] = Query(default=None),
    target_device_id: Optional[int] = Query(default=None),
    status: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_roles("admin", "manager")),
    db: Session = Depends(get_db),
):
    """Stream filtered security audit logs as a CSV download (Admin & Manager only)."""
    rows = build_audit_log_query(
        db,
        action=action,
        actor_username=actor_username,
        target_device_id=target_device_id,
        status=status,
        date_from=date_from,
        date_to=date_to,
    ).all()

    def _csv_iter():
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "created_at",
                "actor_user_id",
                "actor_username",
                "actor_role",
                "actor_ip",
                "action",
                "target_device_id",
                "target_hostname",
                "target_ip",
                "resource_path",
                "status",
                "details",
            ]
        )
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)

        for r in rows:
            ts_str = r.created_at.isoformat() if r.created_at else ""
            details_str = json.dumps(r.details, ensure_ascii=False) if r.details is not None else ""
            writer.writerow(
                [
                    r.id,
                    ts_str,
                    r.actor_user_id if r.actor_user_id is not None else "",
                    r.actor_username or "",
                    r.actor_role or "",
                    r.actor_ip or "",
                    r.action,
                    r.target_device_id if r.target_device_id is not None else "",
                    r.target_hostname or "",
                    r.target_ip or "",
                    r.resource_path or "",
                    r.status,
                    details_str,
                ]
            )
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate(0)

    return StreamingResponse(
        _csv_iter(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="security_audit_logs.csv"'},
    )
