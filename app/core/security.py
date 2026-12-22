"""Role-Based Access Control (RBAC) dependencies and append-only security audit logging."""

import logging
from typing import Any, Dict, Optional, Tuple

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.database import SessionLocal, get_db
from app.models import AppSetting, SecurityAuditLog, StaffUser, utcnow
from app.security import verify_session_payload

logger = logging.getLogger("nettrack.security")

SESSION_COOKIE_NAME = "nettrack_session"
VALID_ROLES: Tuple[str, ...] = ("admin", "manager", "technician", "viewer")


def normalize_role(raw_role: Optional[str], default: str = "viewer") -> str:
    """Normalize legacy Title Case or mixed-case roles into canonical lowercase RBAC roles."""
    cleaned = (raw_role or "").strip().lower()
    if cleaned in VALID_ROLES:
        return cleaned
    return default


def extract_actor_ip(conn: Any) -> Optional[str]:
    """Safely extract client IP from a FastAPI Request or WebSocket."""
    if conn is None:
        return None
    try:
        headers = getattr(conn, "headers", None)
        if headers:
            forwarded = (headers.get("x-forwarded-for") or "").strip()
            if forwarded:
                raw = forwarded.split(",")[0].strip()
                if raw == "::1":
                    return "127.0.0.1"
                if raw.startswith("::ffff:"):
                    return raw[7:]
                return raw[:45]
        client = getattr(conn, "client", None)
        if client and getattr(client, "host", None):
            raw = str(client.host).strip()
            if raw == "::1":
                return "127.0.0.1"
            if raw.startswith("::ffff:"):
                return raw[7:]
            return raw[:45]
    except Exception:
        return None
    return None


def is_auth_active(db: Session) -> bool:
    """Return True when IT staff authentication is enabled with at least one valid account."""
    enabled_row = db.query(AppSetting).filter(AppSetting.key == "admin_auth_enabled").first()
    if not (enabled_row and enabled_row.value == "true"):
        return False
    has_staff = db.query(StaffUser).filter(StaffUser.is_active == True).count() > 0
    if has_staff:
        return True
    hash_row = db.query(AppSetting).filter(AppSetting.key == "admin_password_hash").first()
    return bool(hash_row and hash_row.value)


def resolve_session_user(db: Session, token: Optional[str]) -> Optional[Dict[str, Any]]:
    """Verify cookie token and check live StaffUser record for instant disable/role updates."""
    payload = verify_session_payload(token)
    if not payload:
        return None
    uid = payload.get("user_id")
    if uid is not None:
        user = db.query(StaffUser).filter(StaffUser.id == int(uid)).first()
        if not user or not user.is_active:
            return None
        return {
            "id": user.id,
            "user_id": user.id,
            "username": user.username,
            "full_name": user.full_name,
            "role": normalize_role(user.role),
        }
    u_match = db.query(StaffUser).filter(StaffUser.username == payload["username"].lower()).first()
    if u_match:
        if not u_match.is_active:
            return None
        return {
            "id": u_match.id,
            "user_id": u_match.id,
            "username": u_match.username,
            "full_name": u_match.full_name,
            "role": normalize_role(u_match.role),
        }
    return {
        "id": None,
        "user_id": None,
        "username": payload["username"],
        "full_name": payload.get("full_name") or payload["username"],
        "role": normalize_role(payload.get("role"), default="admin"),
    }


def _extract_user_fields(user: Any) -> Tuple[Optional[int], Optional[str], Optional[str]]:
    if user is None:
        return None, None, None
    if isinstance(user, dict):
        uid = user.get("user_id") if user.get("user_id") is not None else user.get("id")
        uname = user.get("username") or user.get("admin_user")
        urole = user.get("role")
        return (
            int(uid) if uid is not None else None,
            str(uname)[:128] if uname else None,
            normalize_role(urole) if urole else None,
        )
    uid = getattr(user, "id", None)
    uname = getattr(user, "username", None)
    urole = getattr(user, "role", None)
    return (
        int(uid) if uid is not None else None,
        str(uname)[:128] if uname else None,
        normalize_role(urole) if urole else None,
    )


def _extract_device_fields(device: Any) -> Tuple[Optional[int], Optional[str], Optional[str]]:
    if device is None:
        return None, None, None
    if isinstance(device, dict):
        did = device.get("id") if device.get("id") is not None else device.get("device_id")
        dhost = device.get("hostname")
        dip = device.get("ip_address")
        return (
            int(did) if did is not None else None,
            str(dhost)[:128] if dhost else None,
            str(dip)[:45] if dip else None,
        )
    did = getattr(device, "id", None)
    dhost = getattr(device, "hostname", None)
    dip = getattr(device, "ip_address", None)
    return (
        int(did) if did is not None else None,
        str(dhost)[:128] if dhost else None,
        str(dip)[:45] if dip else None,
    )


def log_audit_event(
    db: Optional[Session],
    action: str,
    user: Any = None,
    request: Any = None,
    device: Any = None,
    resource_path: Optional[str] = None,
    status: str = "success",
    details: Optional[Dict[str, Any]] = None,
    actor_username: Optional[str] = None,
    actor_role: Optional[str] = None,
    actor_ip: Optional[str] = None,
    target_device_id: Optional[int] = None,
    target_hostname: Optional[str] = None,
    target_ip: Optional[str] = None,
) -> Optional[SecurityAuditLog]:
    """Append an immutable entry to `security_audit_logs`.

    Never raises if optional metadata is missing or if audit persistence fails.
    When `db` is None, commits on an isolated short-lived session so denied/error
    events are still persisted even when the caller raises HTTPException.
    """
    uid, u_name, u_role = _extract_user_fields(user)
    if u_name is None and request is not None:
        st = getattr(request, "state", None)
        if st is not None:
            uid = getattr(st, "user_id", uid)
            u_name = getattr(st, "admin_user", None) or u_name
            st_role = getattr(st, "user_role", None)
            if st_role:
                u_role = normalize_role(st_role)

    d_id, d_host, d_ip = _extract_device_fields(device)
    resolved_actor_ip = actor_ip or extract_actor_ip(request)
    eff_username = (actor_username or u_name or "anonymous")[:128]
    eff_role = normalize_role(actor_role or u_role, default="anonymous")[:32] if (actor_role or u_role) else None
    eff_status = (status or "success").strip().lower()[:16]
    if eff_status not in ("success", "denied", "error"):
        eff_status = "success"

    entry = SecurityAuditLog(
        actor_user_id=uid,
        actor_username=eff_username,
        actor_role=eff_role,
        actor_ip=resolved_actor_ip[:45] if resolved_actor_ip else None,
        action=(action or "UNKNOWN")[:64],
        target_device_id=target_device_id if target_device_id is not None else d_id,
        target_hostname=(target_hostname or d_host)[:128] if (target_hostname or d_host) else None,
        target_ip=(target_ip or d_ip)[:45] if (target_ip or d_ip) else None,
        resource_path=str(resource_path)[:512] if resource_path else None,
        status=eff_status,
        details=details if isinstance(details, dict) else ({"value": details} if details is not None else None),
        created_at=utcnow(),
    )

    own_session = db is None
    sess = SessionLocal() if own_session else db
    try:
        sess.add(entry)
        sess.commit()
        return entry
    except Exception as exc:
        logger.warning("Failed to persist security audit event %s: %s", action, exc)
        try:
            sess.rollback()
        except Exception:
            pass
        return None
    finally:
        if own_session:
            sess.close()


def get_current_user(request: Request, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Resolve the currently authenticated user (or local_admin when Open LAN Mode is active)."""
    auth_active = is_auth_active(db)
    if not auth_active:
        return {
            "id": None,
            "user_id": None,
            "username": "local_admin",
            "full_name": "Local Admin",
            "role": "admin",
            "auth_active": False,
        }

    session_info = resolve_session_user(db, request.cookies.get(SESSION_COOKIE_NAME))
    if not session_info:
        raise HTTPException(status_code=401, detail="Authentication required")

    session_info["auth_active"] = True
    return session_info


def require_roles(*allowed_roles: str):
    """FastAPI dependency enforcing RBAC roles and recording ACCESS_DENIED audit events."""
    allowed = {normalize_role(r) for r in allowed_roles}

    async def _role_dependency(
        request: Request,
        current_user: Dict[str, Any] = Depends(get_current_user),
    ) -> Dict[str, Any]:
        role = normalize_role(current_user.get("role"))
        if role not in allowed:
            log_audit_event(
                None,
                "ACCESS_DENIED",
                user=current_user,
                request=request,
                status="denied",
                details={
                    "path": request.url.path,
                    "method": request.method,
                    "required_roles": sorted(allowed),
                },
            )
            raise HTTPException(
                status_code=403,
                detail=f"Forbidden: requires role in {', '.join(sorted(allowed))}",
            )
        return current_user

    return _role_dependency
