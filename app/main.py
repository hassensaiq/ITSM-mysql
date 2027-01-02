import asyncio
import getpass
import io
import ipaddress
import json
import os
import platform
import secrets
import socket
import subprocess
import sys
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import quote, urlparse

import segno
from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session, joinedload

from app.backup_manager import create_backup, delete_backup, get_backups_dir, list_backups, resolve_backup_file
from app.core.log_redact import install_log_redaction_filters
from app.core.playbooks import list_playbooks
from app.core.security import (
    VALID_ROLES,
    extract_actor_ip,
    get_current_user,
    log_audit_event,
    normalize_role,
    require_roles,
)
from app.database import (
    BASE_DIR,
    DATA_DIR,
    DATABASE_URL,
    SessionLocal,
    engine,
    ensure_schema,
    get_database_size_kb,
    get_db,
    mask_database_url,
)
from app.dropbox import (
    SECURE_DROPBOX_DIR,
    format_bytes,
    get_device_transfer_folder,
    is_localhost_request,
    list_device_folder_files,
    list_dropbox_inbox,
    resolve_dropbox_file,
    resolve_dropbox_folder,
    resolve_sender_identity,
    save_drop_upload_file,
)
from app.excel_export import build_inventory_workbook, build_tickets_workbook
from app.inventory_collector import (
    CollectedSpecs,
    collect_device_specs,
    infer_device_type_from_signals,
    parse_open_ports_csv,
    run_remote_command,
)
from app.models import (
    AppSetting,
    Device,
    DeviceEvent,
    IPAddress,
    IpPhone,
    KBArticle,
    SecurityAuditLog,
    StaffUser,
    TeamMember,
    Ticket,
    TicketFeedback,
    TicketRemediationRun,
    VLAN,
    parse_uptime_seconds,
    set_sla_targets,
)
from app.notifications import dispatch_alert_sync, fire_alert_background, has_any_channel_configured, send_telegram
from app.remote_agent import build_remote_agent_bat, build_remote_agent_ps1, push_remote_agent_sync
from app.remote_hub import remote_hub
from app.remote_relay import relay
from app.routers.ai import router as ai_router
from app.routers.audit import build_audit_log_query, router as audit_router
from app.routers.devices import router as devices_router
from app.routers.integrations import expire_stale_pending_snapshots, request_agent_snapshot, router as integrations_router
from app.routers.ip_phones import build_ip_phones_query, router as ip_phones_router
from app.routers.remediation import expire_stale_pending_remediations, router as remediation_router
from app.routers.xla import compute_xla_summary, router as xla_router
from app.scanner import calculate_subnet_info, lookup_oui_vendor, probe_single_host, resolve_hostname, scan_subnet
from app.security_audit import audit_host_security_sync
from app.security import (
    KEY_FILE,
    create_session_token,
    decrypt_secret,
    encrypt_secret,
    hash_admin_password,
    resolve_credential_candidates,
    resolve_credentials,
    verify_admin_password,
    verify_session_payload,
    verify_session_token,
)
from app.seed import seed_data, seed_team_members
from app.snmp_probe import snmp_walk_arp_table, snmp_walk_switch_ports
from app.telegram_bot import telegram_polling_loop

UPLOADS_DIR = DATA_DIR / "uploads"
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_UPLOAD_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".pdf"}
MAX_UPLOAD_BYTES = 10 * 1024 * 1024

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

DEVICE_TYPES = ["PC", "Switch", "Router", "Printer", "Access Point", "Server", "Other"]
TICKET_CATEGORIES = [
    "Network / Internet",
    "PC Slow / Hardware",
    "Printer / Peripheral",
    "Software / Login Access",
    "No Dial Tone",
    "One-Way Audio",
    "Extension / Name Change",
    "Voicemail Reset",
    "Network Down",
    "IP Conflict",
    "Hardware",
    "Access",
    "Other",
]
CLIENT_CATEGORIES = [
    "Network / Internet",
    "PC Slow / Hardware",
    "Printer / Peripheral",
    "Software / Login Access",
    "No Dial Tone",
    "One-Way Audio",
    "Extension / Name Change",
    "Voicemail Reset",
    "Other",
]
CLIENT_DEPARTMENTS = [
    "IT",
    "Finance",
    "HR",
    "Operations",
    "Clinical/Medical",
    "Reception",
    "Management",
    "Other",
]
CLIENT_URGENCIES = ["Low", "Medium", "High", "Urgent"]
TICKET_PRIORITIES = ["Low", "Medium", "High", "Urgent", "Critical"]
TICKET_STATUSES = ["Open", "Assigned", "In Progress", "Resolved"]
TEAM_SPECIALTIES = [
    "Network Engineer",
    "Desktop Support",
    "Systems Admin",
    "Helpdesk Specialist",
    "Security & Firewall",
    "Printer & Hardware Tech",
]
TICKET_SOURCES = ["Client Web Portal", "Telegram Bot", "QR Asset Label", "Admin Console", "Email Helpdesk", "SNMP Alert", "Phone Call"]

SCAN_JOBS: Dict[int, dict] = {}

# Zammad-style Quick Resolution Templates for 1-click insertion in Ticket Detail Drawer
RESOLUTION_TEMPLATES: List[dict] = [
    {
        "label": "Print Spooler Reset & Verified",
        "text": "Restarted Windows Print Spooler service, cleared stalled print queue jobs, and verified test page printed cleanly.",
    },
    {
        "label": "DHCP / VLAN Network Restored",
        "text": "Flushed DNS cache, renewed DHCP lease (ipconfig /release && /renew), and verified stable gateway & internal ERP connectivity.",
    },
    {
        "label": "Disk Space Freed (<10% Alert Cleared)",
        "text": "Cleaned Windows Temp, SoftwareDistribution cache, and user temp files; verified C: drive free space is safely above 15%.",
    },
    {
        "label": "AD / Login Credentials Reset",
        "text": "Unlocked account, reset Active Directory / application credentials, and confirmed user signed in successfully.",
    },
    {
        "label": "Switch Port Bounced & Link Verified",
        "text": "Inspected switch interface, bounced port (shut/no shut), verified correct VLAN tagging and full-duplex link up.",
    },
    {
        "label": "Software / ERP Client Repaired",
        "text": "Repaired application client installation, cleared local cache, and verified normal operation with the requester.",
    },
    {
        "label": "Hardware Replaced / Reseated",
        "text": "Diagnosed faulty hardware component, replaced/reseated part, ran post-fix stability check, and updated asset specs.",
    },
    {
        "label": "User Guided & Confirmed Resolved",
        "text": "Guided user remotely via Live Screen, verified issue no longer reproduces, and confirmed ticket can be closed.",
    },
]

# Lightweight in-memory ticket collision tracker: ticket_id -> {viewer_id: {name, seen_at}}
TICKET_VIEWERS: Dict[int, Dict[str, dict]] = {}
TICKET_VIEWER_TTL_SEC = 35.0

# Live telemetry for the background scheduled subnet auto-scanner
AUTO_SCAN_STATE: Dict[str, object] = {
    "last_run_at": None,
    "last_summary": "",
    "next_run_at": None,
    "running": False,
    "interval_minutes": 60,
}


def _prune_ticket_viewers() -> None:
    cutoff = time.time() - TICKET_VIEWER_TTL_SEC
    stale_tickets = []
    for tid, viewers in TICKET_VIEWERS.items():
        expired = [vid for vid, info in viewers.items() if float(info.get("seen_at", 0)) < cutoff]
        for vid in expired:
            viewers.pop(vid, None)
        if not viewers:
            stale_tickets.append(tid)
    for tid in stale_tickets:
        TICKET_VIEWERS.pop(tid, None)


def _touch_ticket_viewer(ticket_id: int, viewer_id: str, actor_name: str) -> List[str]:
    _prune_ticket_viewers()
    clean_vid = (viewer_id or "").strip()[:64]
    clean_name = (actor_name or "IT Staff").strip()
    if clean_vid:
        TICKET_VIEWERS.setdefault(ticket_id, {})[clean_vid] = {
            "name": clean_name,
            "seen_at": time.time(),
        }
    return _other_ticket_viewers(ticket_id, exclude_viewer_id=clean_vid, current_name=clean_name)


def _remove_ticket_viewer(ticket_id: int, viewer_id: str) -> None:
    clean_vid = (viewer_id or "").strip()[:64]
    if ticket_id in TICKET_VIEWERS and clean_vid:
        TICKET_VIEWERS[ticket_id].pop(clean_vid, None)
        if not TICKET_VIEWERS[ticket_id]:
            TICKET_VIEWERS.pop(ticket_id, None)


def _other_ticket_viewers(
    ticket_id: int,
    exclude_viewer_id: str = "",
    current_name: str = "",
) -> List[str]:
    _prune_ticket_viewers()
    viewers = TICKET_VIEWERS.get(ticket_id, {})
    names: List[str] = []
    for vid, info in viewers.items():
        if exclude_viewer_id and vid == exclude_viewer_id:
            continue
        name = str(info.get("name") or "IT Staff")
        if current_name and name == current_name:
            label = f"{name} (another session)"
        else:
            label = name
        if label not in names:
            names.append(label)
    return names


def _all_active_ticket_viewers_map() -> Dict[int, List[str]]:
    _prune_ticket_viewers()
    result: Dict[int, List[str]] = {}
    for tid, viewers in TICKET_VIEWERS.items():
        unique = []
        for info in viewers.values():
            n = str(info.get("name") or "IT Staff")
            if n not in unique:
                unique.append(n)
        if unique:
            result[tid] = unique
    return result


def _sync_sla_targets_from_settings(db: Session) -> None:
    s = _get_settings(db)
    try:
        set_sla_targets(
            urgent_min=int(s.get("sla_urgent_minutes", "30") or 30),
            high_min=int(s.get("sla_high_minutes", "120") or 120),
            medium_min=int(s.get("sla_medium_minutes", "480") or 480),
            low_min=int(s.get("sla_low_minutes", "1440") or 1440),
        )
    except Exception:
        set_sla_targets()


def _seed_default_kb(db: Session) -> None:
    if db.query(KBArticle).count() > 0:
        return
    articles = [
        KBArticle(
            title="Workstation No Internet / DNS Resolution Failure",
            category="Network / Internet",
            symptoms="Browser shows DNS_PROBE_FINISHED_NXDOMAIN, yellow triangle on NIC, or internal hospital apps unreachable.",
            solution="1. Run 'ipconfig /all' and confirm Gateway & DNS point to DC (192.168.10.240).\n2. Flush DNS & renew lease: ipconfig /flushdns && ipconfig /release && ipconfig /renew.\n3. Check physical patch cable & switch port link light.\n4. Ping default gateway and verify VLAN assignment in NetTrack IPAM.",
        ),
        KBArticle(
            title="Network Printer Stuck Queue / Low Toner Alert",
            category="Printer / Peripheral",
            symptoms="Print jobs stay in 'Spooling' or 'Error - Printing' state, or NetTrack shows Low Toner (<=20%).",
            solution="1. Open Printer Web UI directly from NetTrack Device Drawer to verify paper jam or toner cartridge status.\n2. On the PC, restart Print Spooler: Restart-Service Spooler -Force.\n3. Clear stuck files in C:\\Windows\\System32\\spool\\PRINTERS.\n4. Confirm printer IP matches DHCP reservation in VLAN IPAM.",
        ),
        KBArticle(
            title="PC Running Slowly or Low C: Drive Disk Space (<15%)",
            category="PC Slow / Hardware",
            symptoms="Applications freeze, Windows Update fails, or NetTrack flags Low Disk Space alert.",
            solution="1. Check free space in NetTrack Device Drawer -> Disk Volumes.\n2. Clear temporary folders (%TEMP%, C:\\Windows\\Temp, SoftwareDistribution\\Download).\n3. Run Disk Cleanup (cleanmgr) and check for oversized log or imaging cache folders.\n4. Review Installed Software list in NetTrack for unauthorized or heavy background apps.",
        ),
        KBArticle(
            title="Active Directory Login / Domain Trust Relationship Failed",
            category="Software / Login Access",
            symptoms="'The trust relationship between this workstation and the primary domain failed' or account locked out.",
            solution="1. Verify workstation system clock matches DRHAPROADDC01 (within 5 minutes).\n2. Check AD account lock status on DRHAPROADDC01.\n3. Re-establish secure channel in elevated PowerShell: Test-ComputerSecureChannel -Repair -Credential (Get-Credential).",
        ),
    ]
    db.add_all(articles)
    db.commit()


def _seed_default_team(db: Session) -> None:
    seed_team_members(db)


_CRITICAL_OFFLINE_STREAK: Dict[int, int] = {}
_CRITICAL_ALERTED_IDS: set[int] = set()
_CRITICAL_FIXED_IPS = ("10.24.0.1", "10.24.0.2")


def _check_critical_device_alerts(debounce_sweeps: int = 2) -> int:
    """Fire debounced critical-down alerts after `debounce_sweeps` consecutive Offline scans."""
    db = SessionLocal()
    fired = 0
    try:
        settings = _get_settings(db)
        crit_devices = (
            db.query(Device)
            .filter(
                or_(
                    Device.device_type.in_(["Switch", "Server"]),
                    Device.ip_address.in_(_CRITICAL_FIXED_IPS),
                )
            )
            .all()
        )
        for dev in crit_devices:
            if dev.status == "Offline":
                streak = _CRITICAL_OFFLINE_STREAK.get(dev.id, 0) + 1
                _CRITICAL_OFFLINE_STREAK[dev.id] = streak
                if streak == debounce_sweeps and dev.id not in _CRITICAL_ALERTED_IDS:
                    _CRITICAL_ALERTED_IDS.add(dev.id)
                    msg = (
                        f"{dev.device_type} {dev.hostname} ({dev.ip_address}) has been Offline "
                        f"for {debounce_sweeps} consecutive scheduled scans."
                    )
                    _log_device_event(db, dev, "status", "critical", msg)
                    fire_alert_background(
                        settings,
                        f"CRITICAL DOWN: {dev.hostname} ({dev.ip_address})",
                        msg,
                        severity="critical",
                        alert_key=f"crit_down_{dev.id}",
                    )
                    fired += 1
            elif dev.status == "Online":
                _CRITICAL_OFFLINE_STREAK[dev.id] = 0
                if dev.id in _CRITICAL_ALERTED_IDS:
                    _CRITICAL_ALERTED_IDS.discard(dev.id)
                    rec_msg = f"{dev.device_type} {dev.hostname} ({dev.ip_address}) is back Online."
                    _log_device_event(db, dev, "status", "info", rec_msg)
                    fire_alert_background(
                        settings,
                        f"RECOVERED: {dev.hostname} ({dev.ip_address})",
                        rec_msg,
                        severity="ok",
                        alert_key=f"crit_up_{dev.id}",
                    )
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()
    return fired


async def _auto_scan_scheduler():
    """Background scheduled sweep across all VLANs based on Settings auto_scan_interval_minutes."""
    while True:
        try:
            db = SessionLocal()
            try:
                settings = _get_settings(db)
                interval_min = int(settings.get("auto_scan_interval_minutes", "60") or "0")
                do_deep = settings.get("default_full_spec_scan") == "true"
            finally:
                db.close()

            AUTO_SCAN_STATE["interval_minutes"] = interval_min
            if interval_min <= 0:
                AUTO_SCAN_STATE["next_run_at"] = None
                AUTO_SCAN_STATE["running"] = False
                await asyncio.sleep(300)
                continue

            sleep_min = max(5, interval_min)
            AUTO_SCAN_STATE["next_run_at"] = (_utcnow() + timedelta(minutes=sleep_min)).strftime("%Y-%m-%d %H:%M UTC")
            await asyncio.sleep(sleep_min * 60)
            if not any(j.get("state") == "running" for j in SCAN_JOBS.values()):
                AUTO_SCAN_STATE["running"] = True
                job = {
                    "state": "running",
                    "phase": "Scheduled automatic network sweep...",
                    "vlans_done": 0,
                    "vlans_total": 0,
                    "scanned": 0,
                    "total": 0,
                    "found": 0,
                    "pct": 1,
                    "summary": "",
                    "error": "",
                    "compact": True,
                }
                SCAN_JOBS[ALL_VLANS_JOB_KEY] = job
                try:
                    res = await _execute_all_vlans_scan("", "", do_deep, job=job)
                    await asyncio.to_thread(_check_critical_device_alerts, 2)
                    AUTO_SCAN_STATE["last_run_at"] = _utcnow().strftime("%Y-%m-%d %H:%M UTC")
                    AUTO_SCAN_STATE["last_summary"] = res.get("summary", "Auto-scan complete.")
                finally:
                    AUTO_SCAN_STATE["running"] = False
                    SCAN_JOBS.pop(ALL_VLANS_JOB_KEY, None)
        except asyncio.CancelledError:
            break
        except Exception:
            AUTO_SCAN_STATE["running"] = False
            await asyncio.sleep(120)


async def _auto_backup_scheduler():
    """Daily automatic consistent SQLite + Vault backup with rolling retention."""
    await asyncio.sleep(25)
    while True:
        try:
            db = SessionLocal()
            try:
                settings = _get_settings(db)
                enabled = settings.get("auto_backup_enabled", "true").lower() == "true"
                retention = int(settings.get("backup_retention_count", "7") or "7")
                secondary = settings.get("backup_secondary_dir", "").strip() or None
            finally:
                db.close()

            if enabled:
                existing = list_backups()
                needs_backup = True
                if existing:
                    age_sec = _utcnow().timestamp() - float(existing[0]["mtime"])
                    needs_backup = age_sec >= 23 * 3600
                if needs_backup:
                    await asyncio.to_thread(
                        create_backup,
                        retention_count=retention,
                        secondary_dir=secondary,
                        include_vault_key=True,
                    )
            await asyncio.sleep(6 * 3600)
        except asyncio.CancelledError:
            break
        except Exception:
            await asyncio.sleep(1800)


def _migrate_legacy_admin(db: Session) -> None:
    """If an older single-admin password hash exists and staff_users is empty, migrate it into staff_users."""
    if db.query(StaffUser).count() > 0:
        return
    hash_row = db.query(AppSetting).filter(AppSetting.key == "admin_password_hash").first()
    user_row = db.query(AppSetting).filter(AppSetting.key == "admin_username").first()
    if hash_row and hash_row.value:
        uname = (user_row.value.strip().lower() if (user_row and user_row.value) else "admin") or "admin"
        db.add(
            StaffUser(
                username=uname,
                full_name="IT Administrator",
                role="admin",
                password_hash=hash_row.value,
                is_active=True,
            )
        )
        db.commit()


def _is_auth_active(db: Session) -> bool:
    enabled_row = db.query(AppSetting).filter(AppSetting.key == "admin_auth_enabled").first()
    if not (enabled_row and enabled_row.value == "true"):
        return False
    has_staff = db.query(StaffUser).filter(StaffUser.is_active == True).count() > 0
    if has_staff:
        return True
    hash_row = db.query(AppSetting).filter(AppSetting.key == "admin_password_hash").first()
    return bool(hash_row and hash_row.value)


def _resolve_session_user(db: Session, token: Optional[str]) -> Optional[dict]:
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
            "user_id": user.id,
            "username": user.username,
            "full_name": user.full_name,
            "role": normalize_role(user.role),
        }
    # Legacy single-admin token without user_id
    u_match = db.query(StaffUser).filter(StaffUser.username == payload["username"].lower()).first()
    if u_match:
        if not u_match.is_active:
            return None
        return {
            "user_id": u_match.id,
            "username": u_match.username,
            "full_name": u_match.full_name,
            "role": normalize_role(u_match.role),
        }
    return {
        "user_id": None,
        "username": payload["username"],
        "full_name": payload.get("full_name") or payload["username"],
        "role": normalize_role(payload.get("role"), default="admin"),
    }


def _current_actor(request: Request) -> str:
    full = getattr(request.state, "user_full_name", None)
    uname = getattr(request.state, "admin_user", None)
    if full and uname and full.lower() != uname.lower():
        return f"{full} ({uname})"
    return full or uname or "Local Admin"


def _reclassify_stale_other_devices(db: Session) -> int:
    """Backfill OUI vendors and upgrade misclassified 'Other' Windows/Switch/Printer records."""
    changed = 0
    for dev in db.query(Device).all():
        updated = False
        if dev.mac_address and not dev.vendor:
            v = lookup_oui_vendor(dev.mac_address)
            if v:
                dev.vendor = v
                updated = True
        if dev.device_type == "Other":
            inferred = infer_device_type_from_signals(
                open_ports=parse_open_ports_csv(dev.open_ports),
                hostname=dev.hostname,
                vendor=dev.vendor or dev.manufacturer,
                domain_workgroup=dev.domain_workgroup,
                scan_method=dev.last_scan_method,
            )
            if inferred and inferred != "Other":
                dev.device_type = inferred
                updated = True
        if updated:
            changed += 1
    if changed:
        db.commit()
    return changed


@asynccontextmanager
async def lifespan(_app: FastAPI):
    install_log_redaction_filters()
    ensure_schema()
    db = SessionLocal()
    try:
        if os.getenv("AUTO_SEED", "true").lower() == "true":
            seed_data(db)
        _seed_default_kb(db)
        _seed_default_team(db)
        _migrate_legacy_admin(db)
        _sync_sla_targets_from_settings(db)
        _reclassify_stale_other_devices(db)
        expire_stale_pending_snapshots(db)
        expire_stale_pending_remediations(db)
    finally:
        db.close()
    sched_task = asyncio.create_task(_auto_scan_scheduler())
    backup_task = asyncio.create_task(_auto_backup_scheduler())
    tg_task = None
    if os.getenv("DISABLE_TELEGRAM_POLLING", "false").lower() != "true":
        tg_task = asyncio.create_task(
            telegram_polling_loop(_get_settings, lambda: f"http://{_get_server_lan_ip()}:8008")
        )
    yield
    bg_tasks = [t for t in (sched_task, backup_task, tg_task) if t is not None]
    for t in bg_tasks:
        t.cancel()
    for t in bg_tasks:
        try:
            await t
        except asyncio.CancelledError:
            pass
    engine.dispose()


install_log_redaction_filters()

app = FastAPI(
    title="Halah Hospital ITSM",
    lifespan=lifespan,
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
app.include_router(integrations_router)
app.include_router(ip_phones_router)
app.include_router(devices_router)
app.include_router(audit_router)
app.include_router(remediation_router)
app.include_router(xla_router)
app.include_router(ai_router)

SESSION_COOKIE_NAME = "nettrack_session"
PUBLIC_AUTH_EXEMPT_PATHS = {
    "/health",
    "/login",
    "/logout",
    "/submit-ticket",
    "/drop",
    "/api/drop/upload",
    "/api/agent/checkin",
    "/api/webhooks/zabbix",
    "/settings/agent-script",
    "/settings/agent-installer",
    "/settings/remote-agent-script",
    "/settings/remote-agent-installer",
    "/ws/remote/agent",
    "/favicon.ico",
}

LOCALHOST_ONLY_DROPBOX_PREFIXES = (
    "/drop/inbox",
    "/api/drop/download/",
    "/api/drop/open-folder",
)

ADMIN_ONLY_PREFIXES = ("/vault", "/users", "/settings")
STAFF_SELF_SERVICE_PATHS = {"/users/me/password"}
VIEWER_ALLOWED_PREFIXES = (
    "/submit-ticket",
    "/tickets",
    "/logout",
    "/login",
    "/users/me/password",
    "/uploads/",
)


@app.middleware("http")
async def admin_auth_middleware(request: Request, call_next):
    """Protect IT console with multi-user RBAC when Login is enabled; keep Client Portal & Agents public."""
    path = request.url.path
    request.state.admin_user = None
    request.state.user_full_name = None
    request.state.user_role = "admin"
    request.state.user_id = None

    # Strict localhost-only enforcement for Private Drop Box inbox/downloads
    if any(path == p or path.startswith(p) for p in LOCALHOST_ONLY_DROPBOX_PREFIXES):
        if not is_localhost_request(request):
            log_audit_event(
                None,
                "ACCESS_DENIED",
                request=request,
                status="denied",
                details={"path": path, "reason": "localhost_only"},
            )
            if path.startswith("/api/"):
                return JSONResponse(
                    {"detail": "Forbidden: Drop Inbox is only accessible from the server PC (localhost)."},
                    status_code=403,
                )
            return HTMLResponse(
                "403 Forbidden: Drop Inbox is only accessible from the server PC (localhost).",
                status_code=403,
            )

    if (
        path in PUBLIC_AUTH_EXEMPT_PATHS
        or path.startswith("/static/")
        or path.startswith("/ws/agent/")
        or path in ("/agent/client_agent.py", "/agent/requirements.txt")
        or (request.method == "POST" and path.startswith("/api/tickets/") and path.endswith("/snapshots"))
        or (request.method == "POST" and path.startswith("/api/tickets/") and path.endswith("/feedback"))
        or (request.method == "POST" and path.startswith("/api/remediations/") and path.endswith("/result"))
    ):
        return await call_next(request)

    db = SessionLocal()
    try:
        auth_active = _is_auth_active(db)
        session_info = _resolve_session_user(db, request.cookies.get(SESSION_COOKIE_NAME)) if auth_active else None
    finally:
        db.close()

    if not auth_active:
        return await call_next(request)

    if session_info:
        role = normalize_role(session_info.get("role"))
        request.state.admin_user = session_info["username"]
        request.state.user_full_name = session_info.get("full_name") or session_info["username"]
        request.state.user_role = role
        request.state.user_id = session_info.get("user_id")

        # Enforce Admin-only sections (Vault, Users, Settings) while letting Staff change own password
        if (
            role != "admin"
            and path not in STAFF_SELF_SERVICE_PATHS
            and any(path == p or path.startswith(p + "/") for p in ADMIN_ONLY_PREFIXES)
        ):
            log_audit_event(
                None,
                "ACCESS_DENIED",
                user=session_info,
                request=request,
                status="denied",
                details={"path": path, "method": request.method, "required_roles": ["admin"]},
            )
            if request.headers.get("HX-Request"):
                return _with_toast(Response(status_code=403), "Administrator role is required for that action.", "error")
            if path.startswith("/api/") or role == "viewer":
                return JSONResponse({"detail": "Forbidden: administrator role required."}, status_code=403) if path.startswith("/api/") else HTMLResponse("403 Forbidden: Administrator role is required.", status_code=403)
            return _redirect("/dashboard", err="Administrator role is required to access that section.")

        # Enforce viewer role isolation (client portal / own tickets read-only)
        if role == "viewer":
            if path in ("/", "/dashboard"):
                return RedirectResponse(url="/tickets", status_code=303)
            is_allowed_viewer = (
                path in ("/tickets", "/tickets/queue", "/tickets/workload")
                or (request.method == "GET" and path.startswith("/tickets/") and (path.endswith("/drawer") or path.endswith("/viewers")))
                or (request.method == "POST" and path.startswith("/tickets/") and (path.endswith("/heartbeat") or path.endswith("/leave")))
                or (request.method == "GET" and path.startswith("/api/tickets/") and path.endswith("/snapshots"))
                or (
                    request.method == "GET"
                    and (path == "/api/ip-phones" or (path.startswith("/api/ip-phones/") and not path.endswith("/export")))
                )
                or path in ("/logout", "/login", "/users/me/password", "/submit-ticket", "/help")
                or path.startswith("/uploads/")
            )
            if not is_allowed_viewer:
                log_audit_event(
                    None,
                    "ACCESS_DENIED",
                    user=session_info,
                    request=request,
                    status="denied",
                    details={"path": path, "method": request.method, "viewer_restricted": True},
                )
                if path.startswith("/api/"):
                    return JSONResponse({"detail": "Forbidden: viewer role is read-only for own tickets."}, status_code=403)
                return HTMLResponse("403 Forbidden: Viewer role has read-only access to own tickets and client portal.", status_code=403)

        return await call_next(request)

    if path.startswith("/api/"):
        return JSONResponse({"detail": "Authentication required"}, status_code=401)
    if request.headers.get("HX-Request"):
        return Response(status_code=401, headers={"HX-Redirect": "/login"})
    next_url = path + (f"?{request.url.query}" if request.url.query else "")
    return RedirectResponse(url=f"/login?next={quote(next_url)}", status_code=303)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _redirect(url: str, msg: Optional[str] = None, err: Optional[str] = None) -> RedirectResponse:
    sep = "&" if "?" in url else "?"
    if msg:
        url = f"{url}{sep}msg={quote(msg)}"
    elif err:
        url = f"{url}{sep}err={quote(err)}"
    return RedirectResponse(url=url, status_code=303)


def _with_toast(response: Response, message: str, toast_type: str = "success") -> Response:
    response.headers["HX-Trigger"] = json.dumps(
        {"toast": {"message": message, "type": toast_type}}
    )
    return response


def _get_settings(db: Session) -> Dict[str, str]:
    defaults = {
        "scan_concurrency": "64",
        "default_winrm_port": "5985",
        "default_ssh_port": "22",
        "default_full_spec_scan": "false",
        "snmp_communities": "public",
        "auto_scan_interval_minutes": "60",
        # Configurable Ticket SLA Targets (Minutes)
        "sla_urgent_minutes": "30",
        "sla_high_minutes": "120",
        "sla_medium_minutes": "480",
        "sla_low_minutes": "1440",
        # Optional IT Staff Authentication
        "admin_auth_enabled": "false",
        "admin_username": "admin",
        "admin_password_hash": "",
        # External Push Notifications
        "notify_webhook_url": "",
        "notify_telegram_chat_id": "",
        "notify_telegram_token_enc": "",
        "notify_smtp_host": "",
        "notify_smtp_port": "587",
        "notify_smtp_user": "",
        "notify_smtp_pass_enc": "",
        "notify_smtp_from": "",
        "notify_smtp_to": "",
        "notify_smtp_tls": "true",
        "notify_on_offline": "true",
        "notify_on_low_disk": "true",
        "notify_on_low_toner": "true",
        "notify_on_urgent_ticket": "true",
        "notify_on_all_tickets": "true",
        "telegram_bot_enabled": "true",
        "telegram_allow_public_tickets": "true",
        # Automated Rolling Backups
        "auto_backup_enabled": "true",
        "backup_retention_count": "7",
        "backup_secondary_dir": "",
        # Built-in Live Remote Screen (Zero-VNC)
        "remote_require_consent": "false",
        "remote_agent_token": "",
    }
    rows = db.query(AppSetting).all()
    for r in rows:
        defaults[r.key] = r.value
    return defaults


def _get_snmp_communities(settings: Dict[str, str]) -> tuple:
    raw = settings.get("snmp_communities", "public") or "public"
    items = [c.strip() for c in raw.split(",") if c.strip()]
    return tuple(items) if items else ("public",)


def _get_or_create_remote_token(db: Session) -> str:
    row = db.query(AppSetting).filter(AppSetting.key == "remote_agent_token").first()
    if row and row.value and len(row.value.strip()) >= 16:
        return row.value.strip()
    token = secrets.token_urlsafe(24)
    _set_setting(db, "remote_agent_token", token)
    db.commit()
    return token


def _set_setting(db: Session, key: str, value: Optional[str]) -> None:
    row = db.query(AppSetting).filter(AppSetting.key == key).first()
    if value is None or value == "":
        if row:
            db.delete(row)
        return
    if row:
        row.value = value
    else:
        db.add(AppSetting(key=key, value=value))


GLOBAL_VAULT_SLOTS = [
    ("primary", "global_primary_user", "global_primary_password_enc", "Global Primary (Domain Admin)", "e.g. administrator@DHEBH.LOCAL — tried across all domain PCs"),
    ("secondary", "global_secondary_user", "global_secondary_password_enc", "Global Fallback #1 (Local Admin)", "e.g. Administrator — 1st local admin password"),
    ("slot3", "global_slot3_user", "global_slot3_password_enc", "Global Fallback #2 (Local Admin)", "e.g. Administrator or itadmin — 2nd department local password"),
    ("slot4", "global_slot4_user", "global_slot4_password_enc", "Global Fallback #3 (Local Admin)", "e.g. admin — 3rd department local password"),
    ("slot5", "global_slot5_user", "global_slot5_password_enc", "Global Switch / Linux SSH Admin", "e.g. admin / netadmin — tried first on Cisco switches & Linux hosts"),
]


def _get_global_vault(db: Session) -> dict:
    s = _get_settings(db)
    slots = []
    for key, u_key, p_key, label, hint in GLOBAL_VAULT_SLOTS:
        slots.append(
            {
                "key": key,
                "user_field": u_key,
                "pass_field": p_key.replace("_enc", ""),
                "clear_field": f"clear_{key}_password",
                "label": label,
                "hint": hint,
                "username": s.get(u_key, ""),
                "has_password": bool(s.get(p_key)),
            }
        )
    return {
        "slots": slots,
        "primary_user": s.get("global_primary_user", ""),
        "primary_has_password": bool(s.get("global_primary_password_enc")),
        "secondary_user": s.get("global_secondary_user", ""),
        "secondary_has_password": bool(s.get("global_secondary_password_enc")),
    }


def _get_global_creds(db: Session) -> List[tuple]:
    s = _get_settings(db)
    out = []
    seen = set()
    for _key, u_key, p_key, label, _hint in GLOBAL_VAULT_SLOTS:
        u = (s.get(u_key) or "").strip()
        p = decrypt_secret(s.get(p_key))
        if u and p and (u, p) not in seen:
            seen.add((u, p))
            out.append((u, p, label))
    # Legacy fallback slot saved as global_tertiary_*
    tu = (s.get("global_tertiary_user") or "").strip()
    tp = decrypt_secret(s.get("global_tertiary_password_enc"))
    if tu and tp and (tu, tp) not in seen:
        out.append((tu, tp, "Global Switch / Linux SSH Admin (Legacy Tertiary)"))
    return out


def _get_server_lan_ip() -> str:
    """Detect the primary LAN IPv4 address of the host running NetTrack."""
    override = os.getenv("NETTRACK_PUBLIC_IP", "").strip()
    if override:
        return override
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return "127.0.0.1"


def _extract_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        raw = forwarded.split(",")[0].strip()
    elif request.client and request.client.host:
        raw = request.client.host.strip()
    else:
        raw = "127.0.0.1"
    if raw == "::1":
        return "127.0.0.1"
    if raw.startswith("::ffff:"):
        return raw[7:]
    return raw


def _client_portal_url(request: Optional[Request] = None) -> str:
    lan_ip = _get_server_lan_ip()
    port = 8008
    if request is not None:
        if request.url.port:
            port = request.url.port
        host = request.url.hostname or ""
        if host and host not in ("127.0.0.1", "localhost", "0.0.0.0", "testserver"):
            lan_ip = host
    return f"http://{lan_ip}:{port}/submit-ticket"


def _nav_context(db: Session, request: Optional[Request] = None) -> dict:
    vlans = db.query(VLAN).order_by(VLAN.vlan_id.asc()).all()
    devices_count = db.query(Device).count()
    full_specs_count = (
        db.query(Device)
        .filter(
            or_(
                Device.cpu_model.isnot(None),
                Device.serial_number.isnot(None),
                Device.ram_gb.isnot(None),
            )
        )
        .count()
    )
    fingerprinted_count = (
        db.query(Device)
        .filter(
            or_(
                Device.os_firmware.isnot(None),
                Device.manufacturer.isnot(None),
                Device.vendor.isnot(None),
                Device.mac_address.isnot(None),
            )
        )
        .count()
    )
    open_tickets_count = (
        db.query(Ticket).filter(Ticket.status.in_(["Open", "Assigned", "In Progress"])).count()
    )
    kb_count = db.query(KBArticle).count()
    global_vault = _get_global_vault(db)
    vault_count = (
        db.query(VLAN).filter(VLAN.default_admin_password_enc.isnot(None)).count()
        + db.query(Device).filter(Device.admin_password_enc.isnot(None)).count()
        + sum(1 for sl in global_vault["slots"] if sl["has_password"])
    )
    scanner_active = any(j.get("state") == "running" for j in SCAN_JOBS.values())
    try:
        host_user = getpass.getuser()
    except Exception:
        host_user = "Local Admin"

    admin_auth_enabled = _is_auth_active(db)
    staff_users_count = db.query(StaffUser).filter(StaffUser.is_active == True).count()
    current_admin_user = (
        getattr(request.state, "admin_user", None) if request is not None else None
    )
    current_user_fullname = (
        getattr(request.state, "user_full_name", None) if request is not None else None
    )
    current_user_role = normalize_role(
        getattr(request.state, "user_role", "admin") if request is not None else "admin",
        default="admin",
    )
    is_admin_role = (not admin_auth_enabled) or (current_user_role == "admin")
    can_view_audit_logs = (not admin_auth_enabled) or (current_user_role in ("admin", "manager"))
    is_localhost = is_localhost_request(request)
    dropbox_count = None
    if is_localhost:
        try:
            _, dropbox_count, _ = list_dropbox_inbox()
        except Exception:
            dropbox_count = 0

    return {
        "nav_counts": {
            "vlans": len(vlans),
            "devices": devices_count,
            "ip_phones": db.query(IpPhone).count(),
            "full_specs": full_specs_count,
            "fingerprinted": fingerprinted_count,
            "open_tickets": open_tickets_count,
            "kb": kb_count,
            "vault": vault_count,
            "users": staff_users_count,
            **({"dropbox": dropbox_count} if dropbox_count is not None else {}),
        },
        "nav_vlans": vlans,
        "scanner_active": scanner_active,
        "host_user": host_user,
        "admin_auth_enabled": admin_auth_enabled,
        "current_admin_user": current_admin_user,
        "current_user_fullname": current_user_fullname or current_admin_user,
        "current_user_role": current_user_role,
        "is_admin_role": is_admin_role,
        "can_view_audit_logs": can_view_audit_logs,
        "is_localhost": is_localhost,
        "remote_online_ids": remote_hub.online_device_ids(),
        "relay_online_ips": relay.online_ips() | remote_hub.online_ips(),
        "server_lan_ip": _get_server_lan_ip(),
        "client_portal_url": _client_portal_url(request),
    }


def _log_device_event(
    db: Optional[Session],
    device: Device,
    event_type: str,
    severity: str,
    summary: str,
    dedup_hours: int = 0,
) -> None:
    if db is None or not device.id:
        return
    if dedup_hours > 0:
        cutoff = _utcnow() - timedelta(hours=dedup_hours)
        recent = (
            db.query(DeviceEvent)
            .filter(
                DeviceEvent.device_id == device.id,
                DeviceEvent.event_type == event_type,
                DeviceEvent.created_at >= cutoff,
            )
            .first()
        )
        if recent:
            return
    db.add(
        DeviceEvent(
            device_id=device.id,
            event_type=event_type,
            severity=severity,
            summary=summary[:250],
        )
    )
    if severity in ("critical", "warning"):
        try:
            settings = _get_settings(db)
            should_push = (
                (event_type == "status" and severity == "critical" and settings.get("notify_on_offline") == "true")
                or (event_type == "low_disk" and settings.get("notify_on_low_disk") == "true")
                or (event_type == "low_toner" and settings.get("notify_on_low_toner") == "true")
                or (event_type in ("security", "ssl_expiry", "reboot", "hardware") and settings.get("notify_on_offline") == "true")
            )
            if should_push:
                fire_alert_background(
                    settings=settings,
                    title=f"{event_type.replace('_', ' ').title()}: {device.hostname}",
                    message=f"{summary}\nIP: {device.ip_address} | Type: {device.device_type}",
                    severity=severity,
                    alert_key=f"{event_type}:{device.id}",
                )
        except Exception:
            pass


def _apply_specs_to_device(
    device: Device,
    specs: CollectedSpecs,
    now: datetime,
    db: Optional[Session] = None,
) -> None:
    deep_methods = ("WinRM", "WMI/DCOM", "SSH", "Agent Push", "SNMP")
    is_deep = specs.method in deep_methods
    already_deep = (
        (device.last_scan_method in deep_methods)
        and bool(device.cpu_model or device.serial_number or device.ram_gb is not None)
    )

    prev_status = device.status
    prev_user = device.logged_in_user
    prev_ram = device.ram_gb
    prev_os = device.os_firmware
    prev_uptime = device.uptime

    if specs.hostname and (
        not device.hostname
        or device.hostname == device.ip_address
        or device.hostname.startswith("HOST-")
        or is_deep
        or specs.method in ("SMB Fingerprint", "NetBIOS Probe")
    ):
        device.hostname = specs.hostname
    if specs.mac_address:
        device.mac_address = specs.mac_address
    if specs.vendor:
        device.vendor = specs.vendor
    elif device.mac_address and not device.vendor:
        device.vendor = lookup_oui_vendor(device.mac_address)
    if specs.open_ports:
        device.open_ports = ", ".join(map(str, specs.open_ports))
    elif specs.alive:
        device.open_ports = device.open_ports or ""

    if specs.domain_workgroup:
        device.domain_workgroup = specs.domain_workgroup
    if specs.os_firmware and (is_deep or not device.os_firmware or not already_deep):
        device.os_firmware = specs.os_firmware
    if specs.os_build and (is_deep or not device.os_build or not already_deep):
        device.os_build = specs.os_build
    if specs.manufacturer and (is_deep or not device.manufacturer):
        device.manufacturer = specs.manufacturer
    if specs.model and (is_deep or not device.model):
        device.model = specs.model
    if specs.serial_number:
        device.serial_number = specs.serial_number
    if specs.cpu_model:
        device.cpu_model = specs.cpu_model
    if specs.cpu_cores is not None:
        device.cpu_cores = specs.cpu_cores
    if specs.ram_gb is not None:
        device.ram_gb = specs.ram_gb
    if specs.storage_total_gb is not None:
        device.storage_total_gb = specs.storage_total_gb
    if specs.storage_free_gb is not None:
        device.storage_free_gb = specs.storage_free_gb
    if specs.disk_details:
        device.disk_details = specs.disk_details
    if specs.logged_in_user:
        device.logged_in_user = specs.logged_in_user
    if specs.uptime:
        device.uptime = specs.uptime
    if specs.web_admin_url and not device.web_admin_url:
        device.web_admin_url = specs.web_admin_url
    if specs.department_location and not device.department_location:
        device.department_location = specs.department_location
    if specs.installed_software:
        device.installed_software = json.dumps(specs.installed_software[:60])
    if specs.printer_toner_pct is not None:
        device.printer_toner_pct = specs.printer_toner_pct
    if specs.printer_page_count is not None:
        device.printer_page_count = specs.printer_page_count
    if specs.tls_version:
        device.tls_version = specs.tls_version
    if specs.ssl_cert_expiry:
        device.ssl_cert_expiry = specs.ssl_cert_expiry
    if specs.ssl_cert_issuer:
        device.ssl_cert_issuer = specs.ssl_cert_issuer
    if specs.security_risk:
        device.security_risk = specs.security_risk
    if specs.security_findings is not None:
        device.security_findings = json.dumps(specs.security_findings)
    if specs.suggested_device_type and (
        device.device_type in ("Other", "PC") or is_deep
    ):
        device.device_type = specs.suggested_device_type
    elif device.device_type == "Other":
        inferred = infer_device_type_from_signals(
            open_ports=parse_open_ports_csv(device.open_ports),
            hostname=device.hostname,
            vendor=device.vendor or device.manufacturer,
            domain_workgroup=device.domain_workgroup,
            scan_method=specs.method,
        )
        if inferred:
            device.device_type = inferred

    new_status = "Online" if specs.alive else "Offline"
    device.status = new_status
    device.last_checked = now
    device.last_scanned = now
    if is_deep or not already_deep:
        device.last_scan_method = specs.method
        device.last_scan_error = specs.error
    elif already_deep and specs.alive:
        device.last_scan_error = None

    # Record meaningful change history & proactive alerts
    if db is not None and device.id:
        if prev_status in ("Online", "Offline") and prev_status != new_status:
            if new_status == "Offline":
                sev = "critical" if device.device_type in ("Server", "Switch", "Router") else "warning"
                _log_device_event(db, device, "status", sev, f"{device.hostname} ({device.ip_address}) went Offline")
            else:
                _log_device_event(db, device, "status", "info", f"{device.hostname} ({device.ip_address}) came back Online")
        if prev_user and device.logged_in_user and prev_user.lower() != device.logged_in_user.lower():
            _log_device_event(db, device, "user", "info", f"Logged-in user changed: {prev_user} -> {device.logged_in_user}")
        if prev_ram is not None and device.ram_gb is not None and abs(prev_ram - device.ram_gb) >= 1.0:
            _log_device_event(db, device, "hardware", "warning", f"RAM changed: {prev_ram:.1f} GB -> {device.ram_gb:.1f} GB")
        if prev_os and device.os_firmware and prev_os != device.os_firmware and is_deep:
            _log_device_event(db, device, "hardware", "info", f"OS updated: {prev_os[:45]} -> {device.os_firmware[:45]}")
        if prev_uptime and specs.uptime:
            prev_sec = parse_uptime_seconds(prev_uptime)
            new_sec = parse_uptime_seconds(specs.uptime)
            if (
                prev_sec is not None
                and new_sec is not None
                and prev_sec >= 3600
                and new_sec < (prev_sec - 1800)
                and new_sec < 86400
            ):
                sev = "critical" if device.device_type in ("Switch", "Router", "Server", "Access Point") else "warning"
                _log_device_event(
                    db,
                    device,
                    "reboot",
                    sev,
                    f"Unexpected {device.device_type} reboot on {device.hostname}: uptime dropped from {prev_uptime} -> {specs.uptime}",
                    dedup_hours=1,
                )
        if device.critical_disk_alert:
            free_pct = round((device.storage_free_gb / device.storage_total_gb) * 100, 1)
            _log_device_event(
                db,
                device,
                "low_disk",
                "critical",
                f"Critical disk space (<10%) on {device.hostname}: {device.storage_free_gb:.1f} GB free ({free_pct}%)",
                dedup_hours=12,
            )
        elif device.low_disk_alert:
            free_pct = round((device.storage_free_gb / device.storage_total_gb) * 100, 1)
            _log_device_event(
                db, device, "low_disk", "warning",
                f"Low disk space on {device.hostname}: {device.storage_free_gb:.1f} GB free ({free_pct}%)",
                dedup_hours=24,
            )
        if device.low_toner_alert:
            _log_device_event(
                db, device, "low_toner", "warning",
                f"Low printer toner on {device.hostname}: {device.printer_toner_pct}% remaining",
                dedup_hours=24,
            )
        if device.ssl_expiring_alert:
            days = device.ssl_days_left
            sev = "critical" if (days is not None and days < 0) else "warning"
            msg = (
                f"SSL cert EXPIRED on {device.hostname} ({device.ssl_cert_expiry})"
                if (days is not None and days < 0)
                else f"SSL cert expiring in {days}d on {device.hostname} ({device.ssl_cert_expiry})"
            )
            _log_device_event(db, device, "ssl_expiry", sev, msg, dedup_hours=24)
        if device.security_risk == "High" and device.security_finding_list:
            _log_device_event(
                db, device, "security", "warning",
                f"Security risk on {device.hostname}: {device.security_finding_list[0]}",
                dedup_hours=24,
            )


def _build_ipam_rows(db: Session, vlan: VLAN) -> Dict[str, object]:
    subnet_info = calculate_subnet_info(vlan.subnet_cidr)
    usable_ips: List[str] = subnet_info["usable_ips"]

    devices = db.query(Device).filter(Device.vlan_id == vlan.id).all()
    device_by_ip = {d.ip_address: d for d in devices}

    ip_records = db.query(IPAddress).filter(IPAddress.vlan_id == vlan.id).all()
    ip_rec_by_ip = {r.ip_address: r for r in ip_records}

    rows = []
    counts = {"Used": 0, "Reserved": 0, "Available": 0, "Offline": 0}

    for ip in usable_ips:
        dev = device_by_ip.get(ip)
        rec = ip_rec_by_ip.get(ip)

        if dev is not None:
            status = "Used"
            block_state = "Offline" if dev.status == "Offline" else "Active"
            hostname = dev.hostname
            mac = dev.mac_address or (rec.mac_address if rec else None)
            vendor = dev.vendor or dev.manufacturer or (rec.vendor if rec else None) or lookup_oui_vendor(mac)
            open_ports = dev.open_ports or (rec.open_ports if rec else None)
            note = f"{dev.device_type} • {dev.department_location or dev.os_firmware or 'Inventory'}"
            last_seen = dev.last_scanned or dev.last_checked or (rec.last_seen if rec else None)
            if dev.status == "Offline":
                counts["Offline"] += 1
        elif rec is not None and rec.status in ("Reserved", "Used"):
            status = rec.status
            block_state = "Reserved" if rec.status == "Reserved" else "Active"
            hostname = rec.hostname
            mac = rec.mac_address
            vendor = rec.vendor or lookup_oui_vendor(mac)
            open_ports = rec.open_ports
            note = rec.note or ("Discovered by scan" if status == "Used" else "Reserved")
            last_seen = rec.last_seen
        else:
            status = "Available"
            block_state = "Available"
            hostname = None
            mac = None
            vendor = None
            open_ports = None
            note = None
            last_seen = None

        counts[status] += 1
        octet = ip.split(".")[-1]
        rows.append(
            {
                "ip_address": ip,
                "octet": octet,
                "status": status,
                "block_state": block_state,
                "hostname": hostname,
                "mac_address": mac,
                "vendor": vendor,
                "open_ports": open_ports,
                "note": note,
                "last_seen": last_seen,
                "device": dev,
                "is_gateway": ip == vlan.gateway,
            }
        )

    total = len(usable_ips) or 1
    utilization_pct = round(((counts["Used"] + counts["Reserved"]) / total) * 100, 1)
    return {
        "subnet_info": subnet_info,
        "rows": rows,
        "counts": counts,
        "utilization_pct": utilization_pct,
    }


def _next_ticket_code(db: Session) -> str:
    last_ticket = db.query(Ticket).order_by(Ticket.id.desc()).first()
    next_num = 1001 if not last_ticket else 1000 + last_ticket.id + 1
    while db.query(Ticket).filter(Ticket.ticket_code == f"TCK-{next_num}").first():
        next_num += 1
    return f"TCK-{next_num}"


def _infer_vlan_id(db: Session, ip_str: str) -> Optional[int]:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return None
    for v in db.query(VLAN).all():
        try:
            if ip_obj in ipaddress.ip_network(v.subnet_cidr, strict=False):
                return v.id
        except ValueError:
            continue
    return None


async def _execute_vlan_scan(
    vlan_pk: int,
    auth_username: str,
    auth_password: str,
    do_deep_scan: bool,
    job: Optional[dict] = None,
) -> dict:
    db = SessionLocal()
    try:
        vlan = db.query(VLAN).filter(VLAN.id == vlan_pk).first()
        if not vlan:
            raise ValueError("VLAN not found")

        settings = _get_settings(db)
        concurrency = max(8, min(int(settings.get("scan_concurrency", "64")), 128))

        def _on_progress(completed: int, total: int, found: int) -> None:
            if job is not None:
                job["scanned"] = completed
                job["total"] = total
                job["found"] = found
                job["pct"] = int((completed / max(total, 1)) * (70 if do_deep_scan else 100))

        if job is not None:
            job["phase"] = "Scanning subnet via ICMP, ARP & TCP ports..."

        known_vlan_ips = [
            row[0]
            for row in db.query(Device.ip_address).filter(Device.vlan_id == vlan.id).all()
        ]
        live_hosts, total_scanned = await scan_subnet(
            vlan.subnet_cidr,
            max_concurrency=concurrency,
            on_progress=_on_progress,
            known_ips=known_vlan_ips,
        )
        now = _utcnow()
        live_ips = {h.ip_address for h in live_hosts}
        deep_scanned_count = 0
        fingerprinted_count = 0

        for host in live_hosts:
            vendor = host.vendor or lookup_oui_vendor(host.mac_address)
            ports_str = ", ".join(map(str, host.open_ports)) if host.open_ports else ""
            ports_note = f"Open ports: {ports_str}" if ports_str else "ICMP Echo Reply"

            rec = (
                db.query(IPAddress)
                .filter(IPAddress.vlan_id == vlan.id, IPAddress.ip_address == host.ip_address)
                .first()
            )
            if rec is None:
                rec = IPAddress(
                    vlan_id=vlan.id,
                    ip_address=host.ip_address,
                    status="Used",
                    mac_address=host.mac_address,
                    vendor=vendor,
                    hostname=host.hostname,
                    open_ports=ports_str or None,
                    note=ports_note,
                    last_seen=now,
                )
                db.add(rec)
            else:
                if rec.status != "Reserved":
                    rec.status = "Used"
                if host.mac_address:
                    rec.mac_address = host.mac_address
                if vendor:
                    rec.vendor = vendor
                if host.hostname:
                    rec.hostname = host.hostname
                rec.open_ports = ports_str or rec.open_ports
                rec.note = rec.note if rec.status == "Reserved" else ports_note
                rec.last_seen = now

            dev = db.query(Device).filter(Device.ip_address == host.ip_address).first()
            if dev:
                dev.status = "Online"
                dev.last_checked = now
                if host.mac_address and not dev.mac_address:
                    dev.mac_address = host.mac_address
                if vendor and not dev.vendor:
                    dev.vendor = vendor
                if ports_str:
                    dev.open_ports = ports_str

        vlan_devices = db.query(Device).filter(Device.vlan_id == vlan.id).all()
        for dev in vlan_devices:
            if dev.ip_address not in live_ips:
                was_online = dev.status == "Online"
                dev.status = "Offline"
                dev.last_checked = now
                if was_online:
                    sev = "critical" if dev.device_type in ("Server", "Switch", "Router") else "warning"
                    _log_device_event(db, dev, "status", sev, f"{dev.hostname} ({dev.ip_address}) went Offline")

        db.flush()

        if live_hosts:
            if job is not None:
                job["phase"] = (
                    f"Extracting WinRM/WMI/SSH/SNMP & SMB specs for {len(live_hosts)} live host(s)..."
                    if do_deep_scan
                    else f"Fingerprinting OS, SNMP & Vendor on {len(live_hosts)} live host(s)..."
                )
                job["pct"] = 80

            spec_sem = asyncio.Semaphore(8 if not do_deep_scan else 5)
            global_creds = _get_global_creds(db) if do_deep_scan else []
            snmp_comms = _get_snmp_communities(settings)

            async def _collect_for_host(h):
                async with spec_sem:
                    existing_dev = db.query(Device).filter(Device.ip_address == h.ip_address).first()
                    cred_candidates = (
                        resolve_credential_candidates(
                            device=existing_dev,
                            vlan=vlan,
                            override_user=auth_username,
                            override_pass=auth_password,
                            global_creds=global_creds,
                        )
                        if do_deep_scan
                        else []
                    )
                    inferred_type = (
                        existing_dev.device_type
                        if existing_dev
                        else (
                            "Printer"
                            if 9100 in h.open_ports
                            else "PC"
                            if (5985 in h.open_ports or 3389 in h.open_ports or 135 in h.open_ports or 445 in h.open_ports)
                            else "Switch"
                            if 22 in h.open_ports
                            else "Other"
                        )
                    )
                    specs = await collect_device_specs(
                        ip=h.ip_address,
                        device_type=inferred_type,
                        ssh_port=existing_dev.ssh_port if existing_dev else int(settings.get("default_ssh_port", "22")),
                        winrm_port=existing_dev.winrm_port if existing_dev else int(settings.get("default_winrm_port", "5985")),
                        probe=h,
                        credentials=cred_candidates,
                        snmp_communities=snmp_comms,
                        known_open_ports=parse_open_ports_csv(existing_dev.open_ports) if existing_dev else None,
                    )
                    return h, existing_dev, specs

            collected_list = await asyncio.gather(*(_collect_for_host(h) for h in live_hosts))
            for h, existing_dev, specs in collected_list:
                is_new_dev = existing_dev is None
                if existing_dev is None:
                    inferred_type = specs.suggested_device_type or (
                        "Printer"
                        if 9100 in h.open_ports
                        else "PC"
                        if (5985 in h.open_ports or 3389 in h.open_ports or 445 in h.open_ports)
                        else "Other"
                    )
                    existing_dev = Device(
                        hostname=specs.hostname or f"HOST-{h.ip_address.replace('.', '-')}",
                        device_type=inferred_type,
                        ip_address=h.ip_address,
                        vlan_id=vlan.id,
                    )
                    db.add(existing_dev)
                    db.flush()
                    _log_device_event(
                        db,
                        existing_dev,
                        "new_device",
                        "info",
                        f"New device discovered on VLAN {vlan.vlan_id}: {existing_dev.hostname} ({h.ip_address})",
                    )
                _apply_specs_to_device(existing_dev, specs, now, db=db)
                if specs.method in ("WinRM", "WMI/DCOM", "SSH", "SNMP"):
                    deep_scanned_count += 1
                elif specs.method in ("SMB Fingerprint", "NetBIOS Probe", "Banner Probe"):
                    fingerprinted_count += 1

                ip_rec = (
                    db.query(IPAddress)
                    .filter(IPAddress.vlan_id == vlan.id, IPAddress.ip_address == h.ip_address)
                    .first()
                )
                if ip_rec:
                    if existing_dev.hostname and not existing_dev.hostname.startswith("HOST-"):
                        ip_rec.hostname = existing_dev.hostname
                    if existing_dev.mac_address:
                        ip_rec.mac_address = existing_dev.mac_address
                    if existing_dev.vendor:
                        ip_rec.vendor = existing_dev.vendor

        db.commit()

        summary = f"Scanned {total_scanned} IPs in {vlan.subnet_cidr}: {len(live_hosts)} live host(s)."
        if deep_scanned_count or fingerprinted_count:
            summary += f" Full specs: {deep_scanned_count}, OS/Vendor fingerprinted: {fingerprinted_count}."

        if job is not None:
            job["pct"] = 100
            job["state"] = "done"
            job["summary"] = summary

        return {
            "total_scanned": total_scanned,
            "live_count": len(live_hosts),
            "deep_scanned_count": deep_scanned_count,
            "summary": summary,
        }
    except Exception as exc:
        if job is not None:
            job["state"] = "error"
            job["error"] = str(exc)
        raise
    finally:
        db.close()


ALL_VLANS_JOB_KEY = 0


async def _execute_all_vlans_scan(
    auth_username: str,
    auth_password: str,
    do_deep_scan: bool,
    job: Optional[dict] = None,
) -> dict:
    db = SessionLocal()
    try:
        vlans = db.query(VLAN).order_by(VLAN.vlan_id.asc()).all()
        vlan_specs = [
            (v.id, v.vlan_id, v.name, v.subnet_cidr, len(calculate_subnet_info(v.subnet_cidr)["usable_ips"]))
            for v in vlans
        ]
    finally:
        db.close()

    total_vlans = len(vlan_specs)
    total_ips_all = sum(item[4] for item in vlan_specs)
    if job is not None:
        job["vlans_total"] = total_vlans
        job["vlans_done"] = 0
        job["total"] = total_ips_all

    if total_vlans == 0:
        summary = "No VLANs configured to scan."
        if job is not None:
            job["pct"] = 100
            job["state"] = "done"
            job["summary"] = summary
        return {"vlans_scanned": 0, "total_scanned": 0, "live_count": 0, "summary": summary}

    scanned_so_far = 0
    found_so_far = 0
    deep_so_far = 0
    errors: List[str] = []

    try:
        for idx, (v_pk, v_num, v_name, v_cidr, v_ip_count) in enumerate(vlan_specs, start=1):
            sub_job = {
                "state": "running",
                "phase": f"Scanning VLAN {v_num} ({v_name})...",
                "scanned": 0,
                "total": v_ip_count,
                "found": 0,
                "pct": 0,
            }
            if job is not None:
                job["phase"] = f"[{idx}/{total_vlans}] Scanning VLAN {v_num} — {v_name} ({v_cidr})..."

            async def _sync_progress_loop():
                while sub_job["state"] == "running":
                    if job is not None:
                        cur_scanned = scanned_so_far + sub_job.get("scanned", 0)
                        job["scanned"] = cur_scanned
                        job["found"] = found_so_far + sub_job.get("found", 0)
                        base_pct = ((idx - 1) / total_vlans) * 100.0
                        sub_pct = (sub_job.get("pct", 0) / 100.0) * (100.0 / total_vlans)
                        job["pct"] = min(99, max(job.get("pct", 1), int(base_pct + sub_pct)))
                        if "Extracting" in str(sub_job.get("phase", "")):
                            job["phase"] = f"[{idx}/{total_vlans}] VLAN {v_num} ({v_name}): {sub_job['phase']}"
                    await asyncio.sleep(0.25)

            watcher = asyncio.create_task(_sync_progress_loop())
            try:
                res = await _execute_vlan_scan(
                    v_pk, auth_username, auth_password, do_deep_scan, job=sub_job
                )
                scanned_so_far += res.get("total_scanned", v_ip_count)
                found_so_far += res.get("live_count", 0)
                deep_so_far += res.get("deep_scanned_count", 0)
            except Exception as exc:
                scanned_so_far += v_ip_count
                errors.append(f"VLAN {v_num}: {exc}")
            finally:
                sub_job["state"] = "done"
                watcher.cancel()
                try:
                    await watcher
                except asyncio.CancelledError:
                    pass

            if job is not None:
                job["vlans_done"] = idx
                job["scanned"] = scanned_so_far
                job["found"] = found_so_far
                job["pct"] = min(99, int((idx / total_vlans) * 100))

        summary = (
            f"Scanned all {total_vlans} VLAN(s) ({scanned_so_far} IPs): "
            f"{found_so_far} live host(s) discovered."
        )
        if do_deep_scan:
            summary += f" Deep specs extracted on {deep_so_far} host(s)."
        if errors:
            summary += f" ({len(errors)} VLAN warning(s))"

        if job is not None:
            job["pct"] = 100
            job["state"] = "done"
            job["summary"] = summary

        return {
            "vlans_scanned": total_vlans,
            "total_scanned": scanned_so_far,
            "live_count": found_so_far,
            "deep_scanned_count": deep_so_far,
            "summary": summary,
        }
    except Exception as exc:
        if job is not None:
            job["state"] = "error"
            job["error"] = str(exc)
        raise


# ---------------------------------------------------------------------------
# Global Instant Search
# ---------------------------------------------------------------------------
@app.get("/health")
def health_check():
    """Lightweight read-only health check endpoint for uptime and smoke tests."""
    return {"status": "ok"}


@app.get("/api/search", response_class=HTMLResponse)
def global_search(
    request: Request,
    q: str = Query(default=""),
    db: Session = Depends(get_db),
):
    term = q.strip()
    if not term:
        return HTMLResponse("")

    like = f"%{term}%"
    devices = (
        db.query(Device)
        .options(joinedload(Device.vlan))
        .filter(
            or_(
                Device.hostname.ilike(like),
                Device.ip_address.ilike(like),
                Device.mac_address.ilike(like),
                Device.serial_number.ilike(like),
                Device.asset_tag.ilike(like),
                Device.manufacturer.ilike(like),
                Device.model.ilike(like),
                Device.os_firmware.ilike(like),
                Device.installed_software.ilike(like),
                Device.logged_in_user.ilike(like),
                Device.switch_name.ilike(like),
                Device.switch_port.ilike(like),
                Device.switch_vlan.ilike(like),
            )
        )
        .limit(6)
        .all()
    )
    vlans = (
        db.query(VLAN)
        .filter(
            or_(
                VLAN.name.ilike(like),
                VLAN.subnet_cidr.ilike(like),
                VLAN.gateway.ilike(like),
            )
        )
        .limit(4)
        .all()
    )
    if term.isdigit():
        by_vid = db.query(VLAN).filter(VLAN.vlan_id == int(term)).all()
        for v in by_vid:
            if v not in vlans:
                vlans.append(v)

    tickets = (
        db.query(Ticket)
        .filter(
            or_(
                Ticket.ticket_code.ilike(like),
                Ticket.title.ilike(like),
                Ticket.device_name.ilike(like),
                Ticket.ip_address.ilike(like),
                Ticket.requester.ilike(like),
                Ticket.department.ilike(like),
            )
        )
        .limit(5)
        .all()
    )

    return templates.TemplateResponse(
        request,
        "partials/search_results.html",
        {
            "q": term,
            "devices": devices,
            "vlans": vlans,
            "tickets": tickets,
        },
    )


# ---------------------------------------------------------------------------
# Client Self-Service Web Ticket Portal (Standalone, No Admin Navigation)
# ---------------------------------------------------------------------------
async def _detect_client_context(
    request: Request, db: Session, device_id: Optional[int] = None
) -> dict:
    client_ip = _extract_client_ip(request)
    device = None
    if device_id:
        device = (
            db.query(Device)
            .options(joinedload(Device.vlan))
            .filter(Device.id == device_id)
            .first()
        )
    if device is None:
        device = (
            db.query(Device)
            .options(joinedload(Device.vlan))
            .filter(Device.ip_address == client_ip)
            .first()
        )
    eff_ip = device.ip_address if device else client_ip
    vlan = device.vlan if device else None
    if vlan is None:
        inferred_vid = _infer_vlan_id(db, eff_ip)
        if inferred_vid:
            vlan = db.query(VLAN).filter(VLAN.id == inferred_vid).first()

    hostname = device.hostname if device else await resolve_hostname(client_ip, timeout=0.35)
    vlan_label = f"VLAN {vlan.vlan_id} - {vlan.name}" if vlan else None
    return {
        "client_ip": eff_ip,
        "device": device,
        "hostname": hostname,
        "vlan": vlan,
        "vlan_label": vlan_label,
    }


@app.get("/uploads/{filename}")
def serve_ticket_upload(filename: str):
    """Safely serve uploaded ticket screenshots/attachments."""
    safe_name = Path(filename).name
    if safe_name != filename or Path(safe_name).suffix.lower() not in ALLOWED_UPLOAD_EXTS:
        raise HTTPException(status_code=404, detail="Attachment not found")
    target = UPLOADS_DIR / safe_name
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail="Attachment not found")
    return FileResponse(target)


@app.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    next: str = Query(default="/dashboard"),
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    if not _is_auth_active(db):
        return RedirectResponse(url="/dashboard", status_code=303)
    if _resolve_session_user(db, request.cookies.get(SESSION_COOKIE_NAME)):
        return RedirectResponse(url="/dashboard", status_code=303)
    safe_next = next if (next.startswith("/") and not next.startswith("//")) else "/dashboard"
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "next_url": safe_next,
            "default_username": "",
            "msg": msg,
            "err": err,
        },
    )


@app.post("/login")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next_url: str = Form(default="/dashboard"),
    db: Session = Depends(get_db),
):
    clean_u = username.strip().lower()
    safe_next = next_url if (next_url.startswith("/") and not next_url.startswith("//")) else "/dashboard"

    # 1. Authenticate against multi-user staff_users table
    staff = db.query(StaffUser).filter(StaffUser.username == clean_u).first()
    if staff is not None:
        if not staff.is_active:
            log_audit_event(
                None,
                "LOGIN_FAILED",
                user=staff,
                request=request,
                status="denied",
                details={"reason": "account_disabled"},
            )
            return templates.TemplateResponse(
                request,
                "login.html",
                {
                    "next_url": safe_next,
                    "default_username": username.strip(),
                    "msg": None,
                    "err": "This IT staff account is disabled. Contact your administrator.",
                },
                status_code=403,
            )
        if verify_admin_password(password, staff.password_hash):
            staff.last_login_at = _utcnow()
            db.commit()
            norm_role = normalize_role(staff.role)
            log_audit_event(
                db,
                "LOGIN_SUCCESS",
                user=staff,
                request=request,
                status="success",
            )
            token = create_session_token(
                username=staff.username,
                role=norm_role,
                full_name=staff.full_name,
                user_id=staff.id,
            )
            # Non-admins redirected away from admin-only paths; viewers land on /tickets
            if norm_role != "admin" and any(safe_next == p or safe_next.startswith(p + "/") for p in ADMIN_ONLY_PREFIXES):
                safe_next = "/dashboard"
            if norm_role == "viewer" and safe_next in ("/", "/dashboard"):
                safe_next = "/tickets"
            resp = RedirectResponse(url=safe_next, status_code=303)
            resp.set_cookie(
                key=SESSION_COOKIE_NAME,
                value=token,
                max_age=86400,
                httponly=True,
                samesite="lax",
            )
            return resp
    else:
        # 2. Legacy single-admin setting fallback
        settings = _get_settings(db)
        expected_user = (settings.get("admin_username") or "admin").strip().lower()
        stored_hash = settings.get("admin_password_hash") or ""
        if clean_u == expected_user and verify_admin_password(password, stored_hash):
            log_audit_event(
                None,
                "LOGIN_SUCCESS",
                actor_username=clean_u,
                actor_role="admin",
                request=request,
                status="success",
                details={"legacy_fallback": True},
            )
            token = create_session_token(username=clean_u, role="admin", full_name="IT Administrator")
            resp = RedirectResponse(url=safe_next, status_code=303)
            resp.set_cookie(
                key=SESSION_COOKIE_NAME,
                value=token,
                max_age=86400,
                httponly=True,
                samesite="lax",
            )
            return resp

    log_audit_event(
        None,
        "LOGIN_FAILED",
        actor_username=clean_u or "anonymous",
        request=request,
        status="denied",
        details={"reason": "invalid_credentials"},
    )
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "next_url": safe_next,
            "default_username": username.strip(),
            "msg": None,
            "err": "Invalid IT staff username or password.",
        },
        status_code=401,
    )


@app.get("/logout")
@app.post("/logout")
def logout_route():
    resp = RedirectResponse(url="/login?msg=Signed+out+safely.", status_code=303)
    resp.delete_cookie(SESSION_COOKIE_NAME)
    return resp


@app.get("/submit-ticket", response_class=HTMLResponse)
async def client_submit_ticket_page(
    request: Request,
    device_id: Optional[int] = Query(default=None),
    code: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    ctx = await _detect_client_context(request, db, device_id=device_id)
    clean_code = (code or "").strip().upper()
    lookup_ticket = None
    lookup_feedback = None
    if clean_code:
        lookup_ticket = (
            db.query(Ticket)
            .options(joinedload(Ticket.feedback))
            .filter(func.upper(Ticket.ticket_code) == clean_code)
            .first()
        )
        if lookup_ticket is not None:
            lookup_feedback = lookup_ticket.feedback
    return templates.TemplateResponse(
        request,
        "submit_ticket.html",
        {
            "detected_ip": ctx["client_ip"],
            "detected_device": ctx["device"],
            "detected_hostname": ctx["hostname"],
            "detected_vlan_label": ctx["vlan_label"],
            "prelinked_device_id": ctx["device"].id if (device_id and ctx["device"]) else None,
            "departments": CLIENT_DEPARTMENTS,
            "categories": CLIENT_CATEGORIES,
            "urgencies": CLIENT_URGENCIES,
            "submitted_ticket": None,
            "lookup_code": clean_code,
            "lookup_ticket": lookup_ticket,
            "lookup_feedback": lookup_feedback,
            "error_msg": None,
        },
    )


@app.post("/submit-ticket", response_class=HTMLResponse)
async def client_submit_ticket_post(
    request: Request,
    background_tasks: BackgroundTasks,
    requester_name: str = Form(...),
    department: str = Form(...),
    department_custom: str = Form(default=""),
    category: str = Form(default="Other"),
    urgency: str = Form(default="Medium"),
    description: str = Form(...),
    device_id: Optional[str] = Form(default=""),
    attachment: Optional[UploadFile] = File(default=None),
    db: Session = Depends(get_db),
):
    pre_id = int(device_id) if (device_id and device_id.isdigit()) else None
    ctx = await _detect_client_context(request, db, device_id=pre_id)
    clean_name = requester_name.strip()
    clean_desc = description.strip()
    resolved_dept = (
        department_custom.strip()
        if department == "Other" and department_custom.strip()
        else department.strip()
    )

    if not clean_name or not clean_desc:
        return templates.TemplateResponse(
            request,
            "submit_ticket.html",
            {
                "detected_ip": ctx["client_ip"],
                "detected_device": ctx["device"],
                "detected_hostname": ctx["hostname"],
                "detected_vlan_label": ctx["vlan_label"],
                "prelinked_device_id": pre_id,
                "departments": CLIENT_DEPARTMENTS,
                "categories": CLIENT_CATEGORIES,
                "urgencies": CLIENT_URGENCIES,
                "submitted_ticket": None,
                "error_msg": "Please fill in your name and a description of the problem.",
            },
            status_code=400,
        )

    saved_attachment: Optional[str] = None
    if attachment and attachment.filename:
        ext = Path(attachment.filename).suffix.lower()
        if ext in ALLOWED_UPLOAD_EXTS:
            raw_bytes = await attachment.read(MAX_UPLOAD_BYTES + 1)
            if len(raw_bytes) <= MAX_UPLOAD_BYTES and len(raw_bytes) > 0:
                saved_attachment = f"tck_{uuid.uuid4().hex[:12]}{ext}"
                (UPLOADS_DIR / saved_attachment).write_bytes(raw_bytes)

    first_line = next((ln.strip() for ln in clean_desc.splitlines() if ln.strip()), clean_desc)
    subject = first_line[:105] + ("..." if len(first_line) > 105 else "")
    dev = ctx["device"]
    priority = urgency if urgency in TICKET_PRIORITIES else "Medium"

    ticket = Ticket(
        ticket_code=_next_ticket_code(db),
        device_id=dev.id if dev else None,
        device_name=dev.hostname if dev else (ctx["hostname"] or f"Client-{ctx['client_ip']}"),
        ip_address=ctx["client_ip"],
        vlan_label=ctx["vlan_label"],
        hardware_specs=dev.hardware_summary if dev else None,
        title=subject,
        description=clean_desc,
        requester=clean_name,
        department=resolved_dept or "General",
        source="QR Asset Label" if pre_id else "Client Web Portal",
        category=category,
        priority=priority,
        status="Open",
        attachment_filename=saved_attachment,
    )
    ticket.append_activity(
        f"Submitted via Client Web Portal from {ctx['client_ip']}"
        + (f" ({ticket.device_name})" if ticket.device_name else "")
        + f" — {resolved_dept} ({priority} urgency).",
        actor=clean_name,
    )
    db.add(ticket)
    db.commit()
    db.refresh(ticket)
    if ticket.device_id:
        background_tasks.add_task(request_agent_snapshot, ticket.id, ticket.device_id)

    try:
        s = _get_settings(db)
        should_notify = (
            s.get("notify_on_all_tickets") == "true"
            or (ticket.priority in ("Urgent", "Critical") and s.get("notify_on_urgent_ticket") == "true")
        )
        if should_notify:
            sev = "critical" if ticket.priority in ("Urgent", "Critical") else ("warning" if ticket.priority == "High" else "info")
            lan_ip = _get_server_lan_ip()
            fire_alert_background(
                settings=s,
                title=f"New {ticket.priority} Ticket: {ticket.ticket_code}",
                message=(
                    f"From: {ticket.requester} ({ticket.department})\n"
                    f"Device: {ticket.device_name or 'General'} ({ticket.ip_address or 'N/A'})\n"
                    f"Category: {ticket.category}\n"
                    f"Issue: {ticket.description}\n"
                    + (f"Attachment: {ticket.attachment_filename}\n" if ticket.attachment_filename else "")
                    + f"Open: http://{lan_ip}:8008/tickets"
                ),
                severity=sev,
                alert_key=f"ticket:{ticket.id}",
            )
    except Exception:
        pass

    return templates.TemplateResponse(
        request,
        "submit_ticket.html",
        {
            "detected_ip": ctx["client_ip"],
            "detected_device": dev,
            "detected_hostname": ctx["hostname"],
            "detected_vlan_label": ctx["vlan_label"],
            "departments": CLIENT_DEPARTMENTS,
            "categories": CLIENT_CATEGORIES,
            "urgencies": CLIENT_URGENCIES,
            "submitted_ticket": ticket,
            "error_msg": None,
        },
    )


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(
    request: Request,
    vlan_id: Optional[int] = Query(default=None),
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    vlans = db.query(VLAN).order_by(VLAN.vlan_id.asc()).all()
    devices = db.query(Device).options(joinedload(Device.vlan)).all()
    open_tickets = (
        db.query(Ticket)
        .filter(Ticket.status.in_(["Open", "Assigned", "In Progress"]))
        .order_by(Ticket.created_at.desc())
        .all()
    )
    critical_high_count = sum(1 for t in open_tickets if t.priority in ("Critical", "Urgent", "High"))
    offline_devices = [d for d in devices if d.status == "Offline"]
    online_count = sum(1 for d in devices if d.status == "Online")
    total_dev = len(devices)
    online_pct = round((online_count / total_dev) * 100, 1) if total_dev else 0.0
    inventoried_count = sum(1 for d in devices if d.completeness_tier == "full")
    fingerprinted_only_count = sum(1 for d in devices if d.completeness_tier == "partial")
    basic_only_count = sum(1 for d in devices if d.completeness_tier == "basic")
    enriched_pct = round(((inventoried_count + fingerprinted_only_count) / total_dev) * 100, 1) if total_dev else 0.0
    full_spec_pct = round((inventoried_count / total_dev) * 100, 1) if total_dev else 0.0

    # Count duplicate hostnames (e.g. same PC seen on two DHCP IPs)
    host_counts: Dict[str, int] = {}
    for d in devices:
        if d.hostname and not d.hostname.startswith("HOST-"):
            key = d.hostname.split(".")[0].lower()
            host_counts[key] = host_counts.get(key, 0) + 1
    duplicate_host_groups = sum(1 for c in host_counts.values() if c > 1)

    vlan_stats = []
    overall_used_reserved = 0
    overall_total_ips = 0
    for v in vlans:
        ipam = _build_ipam_rows(db, v)
        used_res = ipam["counts"]["Used"] + ipam["counts"]["Reserved"]
        overall_used_reserved += used_res
        overall_total_ips += len(ipam["rows"])
        v_devs = [d for d in devices if d.vlan_id == v.id]
        v_online = sum(1 for d in v_devs if d.status == "Online")
        v_enriched = sum(1 for d in v_devs if d.completeness_tier in ("full", "partial"))
        v_full = sum(1 for d in v_devs if d.completeness_tier == "full")
        vlan_stats.append(
            {
                "vlan": v,
                "used": ipam["counts"]["Used"],
                "reserved": ipam["counts"]["Reserved"],
                "available": ipam["counts"]["Available"],
                "offline": ipam["counts"]["Offline"],
                "total": len(ipam["rows"]),
                "utilization_pct": ipam["utilization_pct"],
                "device_count": len(v_devs),
                "online_count": v_online,
                "enriched_count": v_enriched,
                "full_spec_count": v_full,
            }
        )

    overall_ip_pct = (
        round((overall_used_reserved / overall_total_ips) * 100, 1)
        if overall_total_ips
        else 0.0
    )

    selected_vlan = None
    if vlan_id is not None:
        selected_vlan = next((v for v in vlans if v.id == vlan_id), None)
    if selected_vlan is None and vlans:
        selected_vlan = vlans[0]
    dashboard_ipam = _build_ipam_rows(db, selected_vlan) if selected_vlan else None
    settings = _get_settings(db)

    # Build live Proactive Infrastructure Alerts
    proactive_alerts = []
    for d in devices:
        if d.status == "Offline" and d.device_type in ("Server", "Switch", "Router"):
            proactive_alerts.append({
                "severity": "critical",
                "title": f"{d.device_type} Offline: {d.hostname}",
                "detail": f"{d.ip_address} ({d.vlan.name if d.vlan else 'No VLAN'})",
                "device_id": d.id,
            })
        if d.low_disk_alert:
            free_pct = round((d.storage_free_gb / d.storage_total_gb) * 100, 1)
            proactive_alerts.append({
                "severity": "warning",
                "title": f"Low Disk ({free_pct}% free): {d.hostname}",
                "detail": f"{d.storage_free_gb:.1f} / {d.storage_total_gb:.1f} GB",
                "device_id": d.id,
            })
        if d.low_toner_alert:
            proactive_alerts.append({
                "severity": "warning",
                "title": f"Low Printer Toner ({d.printer_toner_pct}%): {d.hostname}",
                "detail": f"{d.ip_address} • {d.model or 'Network Printer'}",
                "device_id": d.id,
            })
        if d.ssl_expiring_alert:
            days = d.ssl_days_left
            is_exp = days is not None and days < 0
            proactive_alerts.append({
                "severity": "critical" if is_exp else "warning",
                "title": f"SSL {'Expired' if is_exp else f'Expiring ({days}d)'}: {d.hostname}",
                "detail": f"{d.ip_address} • {d.ssl_cert_expiry} ({d.ssl_cert_issuer or 'HTTPS'})",
                "device_id": d.id,
            })
        elif d.security_risk == "High" and d.security_finding_list:
            proactive_alerts.append({
                "severity": "warning",
                "title": f"Security Risk ({d.hostname}): {d.security_finding_list[0][:48]}",
                "detail": f"{d.ip_address} • {d.device_type}",
                "device_id": d.id,
            })
    for t in open_tickets:
        if t.sla_status == "breached":
            proactive_alerts.append({
                "severity": "critical",
                "title": f"SLA Breached ({t.sla_label}): {t.ticket_code}",
                "detail": f"{t.title[:60]} ({t.priority})",
                "ticket_id": t.id,
            })

    recent_events = (
        db.query(DeviceEvent)
        .options(joinedload(DeviceEvent.device))
        .order_by(DeviceEvent.created_at.desc())
        .limit(10)
        .all()
    )

    security_stats = {
        "high_risk": sum(1 for d in devices if d.security_risk == "High"),
        "medium_risk": sum(1 for d in devices if d.security_risk == "Medium"),
        "ssl_expiring": sum(1 for d in devices if d.ssl_expiring_alert),
        "ssl_tracked": sum(1 for d in devices if d.ssl_cert_expiry),
    }

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            **_nav_context(db, request),
            "active_page": "dashboard",
            "vlans": vlans,
            "selected_vlan": selected_vlan,
            "dashboard_ipam": dashboard_ipam,
            "default_full_spec": settings.get("default_full_spec_scan") == "true",
            "auto_scan_interval": settings.get("auto_scan_interval_minutes", "60"),
            "proactive_alerts": proactive_alerts[:12],
            "security_stats": security_stats,
            "recent_events": recent_events,
            "total_vlans": len(vlans),
            "total_devices": total_dev,
            "online_devices": online_count,
            "online_pct": online_pct,
            "inventoried_count": inventoried_count,
            "fingerprinted_only_count": fingerprinted_only_count,
            "basic_only_count": basic_only_count,
            "enriched_pct": enriched_pct,
            "full_spec_pct": full_spec_pct,
            "duplicate_host_groups": duplicate_host_groups,
            "offline_devices": offline_devices,
            "open_tickets": open_tickets,
            "critical_high_count": critical_high_count,
            "xla_summary": compute_xla_summary(db, window_days=30),
            "overall_used_reserved": overall_used_reserved,
            "overall_total_ips": overall_total_ips,
            "overall_ip_pct": overall_ip_pct,
            "vlan_stats": vlan_stats,
            "msg": msg,
            "err": err,
        },
    )


@app.get("/dashboard/vlan-grid", response_class=HTMLResponse)
def dashboard_vlan_grid(
    request: Request,
    vlan_id: int = Query(...),
    db: Session = Depends(get_db),
):
    vlan = db.query(VLAN).filter(VLAN.id == vlan_id).first()
    if not vlan:
        raise HTTPException(status_code=404, detail="VLAN not found")
    ipam = _build_ipam_rows(db, vlan)
    return templates.TemplateResponse(
        request,
        "partials/ip_block_map.html",
        {
            "selected_vlan": vlan,
            "ipam": ipam,
            "filtered_rows": ipam["rows"],
        },
    )


# ---------------------------------------------------------------------------
# Interactive Network Topology Map & Passive LAN Security / SSL Audit
# ---------------------------------------------------------------------------
@app.get("/topology", response_class=HTMLResponse)
def topology_page(
    request: Request,
    vlan_id: Optional[str] = Query(default=None),
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    vlans = db.query(VLAN).order_by(VLAN.vlan_id.asc()).all()
    devices = db.query(Device).options(joinedload(Device.vlan)).all()
    stats = {
        "total": len(devices),
        "online": sum(1 for d in devices if d.status == "Online"),
        "offline": sum(1 for d in devices if d.status == "Offline"),
        "infra": sum(1 for d in devices if d.device_type in ("Switch", "Router", "Server", "Access Point")),
        "printers": sum(1 for d in devices if d.device_type == "Printer"),
        "high_risk": sum(1 for d in devices if d.security_risk == "High"),
        "ssl_expiring": sum(1 for d in devices if d.ssl_expiring_alert),
        "ssl_tracked": sum(1 for d in devices if d.ssl_cert_expiry),
    }
    return templates.TemplateResponse(
        request,
        "topology.html",
        {
            **_nav_context(db, request),
            "active_page": "topology",
            "vlans": vlans,
            "selected_vlan_id": int(vlan_id) if (vlan_id and vlan_id.isdigit()) else None,
            "stats": stats,
            "msg": msg,
            "err": err,
        },
    )


@app.get("/api/topology")
def api_topology_data(
    vlan_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    vlans = db.query(VLAN).order_by(VLAN.vlan_id.asc()).all()
    sel_vid = int(vlan_id) if (vlan_id and vlan_id.isdigit()) else None
    devices = db.query(Device).options(joinedload(Device.vlan)).all()
    remote_ids = remote_hub.online_device_ids()

    vlan_groups = []
    for v in vlans:
        if sel_vid is not None and v.id != sel_vid:
            continue
        v_devs = [d for d in devices if d.vlan_id == v.id]
        v_devs.sort(key=lambda d: (
            0 if d.device_type in ("Router", "Switch") else 1 if d.device_type in ("Server", "Access Point") else 2 if d.device_type == "Printer" else 3,
            _ip_sort_key(d.ip_address),
        ))
        nodes = []
        for d in v_devs:
            nodes.append({
                "id": d.id,
                "hostname": d.hostname,
                "ip": d.ip_address,
                "type": d.device_type,
                "status": d.status,
                "vendor": d.manufacturer or d.vendor or "",
                "model": d.model or "",
                "switch_name": d.switch_name or "",
                "switch_port": d.switch_port or "",
                "toner_pct": d.printer_toner_pct,
                "security_risk": d.security_risk or "Low",
                "findings": d.security_finding_list,
                "ssl_expiry": d.ssl_cert_expiry,
                "ssl_days_left": d.ssl_days_left,
                "tls_version": d.tls_version,
                "remote_live": d.id in remote_ids,
            })
        vlan_groups.append({
            "id": v.id,
            "vlan_id": v.vlan_id,
            "name": v.name,
            "subnet": v.subnet_cidr,
            "gateway": v.gateway or "",
            "online": sum(1 for x in nodes if x["status"] == "Online"),
            "offline": sum(1 for x in nodes if x["status"] == "Offline"),
            "high_risk": sum(1 for x in nodes if x["security_risk"] == "High"),
            "ssl_expiring": sum(1 for x in nodes if x["ssl_days_left"] is not None and x["ssl_days_left"] <= 30),
            "nodes": nodes,
        })

    if sel_vid is None:
        unassigned = [d for d in devices if d.vlan_id is None]
        if unassigned:
            u_nodes = [
                {
                    "id": d.id,
                    "hostname": d.hostname,
                    "ip": d.ip_address,
                    "type": d.device_type,
                    "status": d.status,
                    "vendor": d.manufacturer or d.vendor or "",
                    "model": d.model or "",
                    "switch_name": d.switch_name or "",
                    "switch_port": d.switch_port or "",
                    "toner_pct": d.printer_toner_pct,
                    "security_risk": d.security_risk or "Low",
                    "findings": d.security_finding_list,
                    "ssl_expiry": d.ssl_cert_expiry,
                    "ssl_days_left": d.ssl_days_left,
                    "tls_version": d.tls_version,
                    "remote_live": d.id in remote_ids,
                }
                for d in unassigned
            ]
            vlan_groups.append({
                "id": 0,
                "vlan_id": 0,
                "name": "Unassigned / Direct",
                "subnet": "No VLAN",
                "gateway": "",
                "online": sum(1 for x in u_nodes if x["status"] == "Online"),
                "offline": sum(1 for x in u_nodes if x["status"] == "Offline"),
                "high_risk": sum(1 for x in u_nodes if x["security_risk"] == "High"),
                "ssl_expiring": sum(1 for x in u_nodes if x["ssl_days_left"] is not None and x["ssl_days_left"] <= 30),
                "nodes": u_nodes,
            })

    return JSONResponse({
        "core_ip": _get_server_lan_ip(),
        "vlans": vlan_groups,
    })


@app.post("/security/audit-all")
async def security_audit_all_route(
    redirect_to: str = Form(default="/topology"),
    db: Session = Depends(get_db),
):
    """Run a fast, safe, read-only Telnet/FTP & HTTPS SSL certificate expiry audit across online devices."""
    devices = db.query(Device).filter(Device.status == "Online").all()
    if not devices:
        return _redirect(redirect_to, msg="No online devices found to audit.")

    sem = asyncio.Semaphore(24)

    async def _audit_one(dev_id: int, ip: str, open_ports_str: Optional[str], dev_type: str):
        async with sem:
            existing_ports = [int(p.strip()) for p in (open_ports_str or "").split(",") if p.strip().isdigit()]
            res = await asyncio.to_thread(audit_host_security_sync, ip, existing_ports, dev_type, True, 1.3)
            return dev_id, res

    tasks = [_audit_one(d.id, d.ip_address, d.open_ports, d.device_type) for d in devices]
    results = await asyncio.gather(*tasks)

    by_id = {d.id: d for d in devices}
    ssl_found = 0
    high_cnt = 0
    med_cnt = 0
    for dev_id, res in results:
        d = by_id.get(dev_id)
        if not d:
            continue
        if res.get("open_ports"):
            d.open_ports = ", ".join(map(str, res["open_ports"]))
        d.tls_version = res.get("tls_version") or d.tls_version
        d.ssl_cert_expiry = res.get("ssl_cert_expiry") or d.ssl_cert_expiry
        d.ssl_cert_issuer = res.get("ssl_cert_issuer") or d.ssl_cert_issuer
        d.security_risk = res.get("security_risk") or "Low"
        findings = res.get("security_findings") or []
        d.security_findings = json.dumps(findings)
        if res.get("ssl_cert_expiry"):
            ssl_found += 1
        if d.security_risk == "High":
            high_cnt += 1
            if findings:
                _log_device_event(db, d, "security", "warning", f"Security risk on {d.hostname}: {findings[0]}", dedup_hours=24)
        elif d.security_risk == "Medium":
            med_cnt += 1
        if d.ssl_expiring_alert:
            days = d.ssl_days_left
            sev = "critical" if (days is not None and days < 0) else "warning"
            _log_device_event(
                db, d, "ssl_expiry", sev,
                f"SSL cert {'EXPIRED' if (days is not None and days < 0) else f'expiring in {days}d'} on {d.hostname} ({d.ssl_cert_expiry})",
                dedup_hours=24,
            )

    db.commit()
    return _redirect(
        redirect_to,
        msg=f"Security & SSL audit checked {len(devices)} online device(s): {ssl_found} HTTPS certs inspected, {high_cnt} High risk, {med_cnt} Medium risk.",
    )


# ---------------------------------------------------------------------------
# VLANs & IPAM
# ---------------------------------------------------------------------------
@app.get("/vlans", response_class=HTMLResponse)
def vlans_page(
    request: Request,
    vlan_id: Optional[int] = Query(default=None),
    status_filter: str = Query(default="All"),
    q: str = Query(default=""),
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    vlans = db.query(VLAN).order_by(VLAN.vlan_id.asc()).all()
    selected_vlan = None
    if vlan_id is not None:
        selected_vlan = db.query(VLAN).filter(VLAN.id == vlan_id).first()
    if selected_vlan is None and vlans:
        selected_vlan = vlans[0]

    ipam = _build_ipam_rows(db, selected_vlan) if selected_vlan else None
    filtered_rows = []
    if ipam:
        q_lower = q.strip().lower()
        for r in ipam["rows"]:
            if status_filter != "All" and r["status"] != status_filter:
                continue
            if q_lower:
                haystack = " ".join(
                    filter(
                        None,
                        [
                            r["ip_address"],
                            r["hostname"],
                            r["mac_address"],
                            r["vendor"],
                            r["note"],
                        ],
                    )
                ).lower()
                if q_lower not in haystack:
                    continue
            filtered_rows.append(r)

    settings = _get_settings(db)
    return templates.TemplateResponse(
        request,
        "vlans.html",
        {
            **_nav_context(db, request),
            "active_page": "vlans",
            "vlans": vlans,
            "selected_vlan": selected_vlan,
            "ipam": ipam,
            "filtered_rows": filtered_rows,
            "status_filter": status_filter,
            "q": q,
            "device_types": DEVICE_TYPES,
            "default_full_spec": settings.get("default_full_spec_scan") == "true",
            "msg": msg,
            "err": err,
        },
    )


@app.get("/vlans/{vlan_pk}/ip-drawer", response_class=HTMLResponse)
def vlan_ip_drawer(
    request: Request,
    vlan_pk: int,
    ip: str = Query(...),
    db: Session = Depends(get_db),
):
    vlan = db.query(VLAN).filter(VLAN.id == vlan_pk).first()
    if not vlan:
        raise HTTPException(status_code=404, detail="VLAN not found")

    dev = (
        db.query(Device)
        .options(joinedload(Device.vlan), joinedload(Device.events))
        .filter(Device.vlan_id == vlan.id, Device.ip_address == ip)
        .first()
    )
    if dev:
        ctx = _build_device_drawer_context(db, dev)
        ctx["from_vlan"] = vlan
        return templates.TemplateResponse(
            request,
            "partials/device_drawer.html",
            ctx,
        )

    rec = (
        db.query(IPAddress)
        .filter(IPAddress.vlan_id == vlan.id, IPAddress.ip_address == ip)
        .first()
    )
    return templates.TemplateResponse(
        request,
        "partials/ip_drawer.html",
        {
            "vlan": vlan,
            "ip_address": ip,
            "ip_rec": rec,
            "device_types": DEVICE_TYPES,
            "is_gateway": ip == vlan.gateway,
        },
    )


@app.post("/vlans")
def create_vlan(
    vlan_id: int = Form(...),
    name: str = Form(...),
    subnet_cidr: str = Form(...),
    gateway: str = Form(default=""),
    description: str = Form(default=""),
    default_admin_user: str = Form(default=""),
    default_admin_password: str = Form(default=""),
    db: Session = Depends(get_db),
):
    try:
        net = ipaddress.ip_network(subnet_cidr.strip(), strict=False)
    except ValueError:
        return _redirect("/vlans", err=f"Invalid subnet CIDR: {subnet_cidr}")

    if gateway.strip():
        try:
            ipaddress.ip_address(gateway.strip())
        except ValueError:
            return _redirect("/vlans", err=f"Invalid gateway IP: {gateway}")

    existing = db.query(VLAN).filter(VLAN.vlan_id == vlan_id).first()
    if existing:
        return _redirect("/vlans", err=f"VLAN {vlan_id} already exists.")

    vlan = VLAN(
        vlan_id=vlan_id,
        name=name.strip(),
        subnet_cidr=str(net),
        gateway=gateway.strip() or None,
        description=description.strip() or None,
        default_admin_user=default_admin_user.strip() or None,
        default_admin_password_enc=encrypt_secret(default_admin_password),
    )
    db.add(vlan)
    db.commit()
    db.refresh(vlan)
    return _redirect(f"/vlans?vlan_id={vlan.id}", msg=f"VLAN {vlan.vlan_id} ({vlan.name}) created.")


@app.post("/vlans/{vlan_pk}/edit")
def edit_vlan(
    vlan_pk: int,
    vlan_id: int = Form(...),
    name: str = Form(...),
    subnet_cidr: str = Form(...),
    gateway: str = Form(default=""),
    description: str = Form(default=""),
    default_admin_user: str = Form(default=""),
    default_admin_password: str = Form(default=""),
    clear_default_password: str = Form(default=""),
    redirect_to: str = Form(default=""),
    db: Session = Depends(get_db),
):
    vlan = db.query(VLAN).filter(VLAN.id == vlan_pk).first()
    if not vlan:
        return _redirect("/vlans", err="VLAN not found.")

    target_url = redirect_to.strip() or f"/vlans?vlan_id={vlan.id}"
    try:
        net = ipaddress.ip_network(subnet_cidr.strip(), strict=False)
    except ValueError:
        return _redirect(target_url, err=f"Invalid subnet CIDR: {subnet_cidr}")

    if gateway.strip():
        try:
            ipaddress.ip_address(gateway.strip())
        except ValueError:
            return _redirect(target_url, err=f"Invalid gateway IP: {gateway}")

    conflict = db.query(VLAN).filter(VLAN.vlan_id == vlan_id, VLAN.id != vlan.id).first()
    if conflict:
        return _redirect(target_url, err=f"VLAN {vlan_id} already exists.")

    vlan.vlan_id = vlan_id
    vlan.name = name.strip()
    vlan.subnet_cidr = str(net)
    vlan.gateway = gateway.strip() or None
    vlan.description = description.strip() or None
    vlan.default_admin_user = default_admin_user.strip() or None
    if clear_default_password == "on":
        vlan.default_admin_password_enc = None
    elif default_admin_password.strip():
        vlan.default_admin_password_enc = encrypt_secret(default_admin_password)

    db.commit()
    return _redirect(target_url, msg=f"VLAN {vlan.vlan_id} ({vlan.name}) updated.")


@app.post("/vlans/{vlan_pk}/delete")
def delete_vlan(vlan_pk: int, db: Session = Depends(get_db)):
    vlan = db.query(VLAN).filter(VLAN.id == vlan_pk).first()
    if not vlan:
        return _redirect("/vlans", err="VLAN not found.")
    label = f"VLAN {vlan.vlan_id}"
    db.delete(vlan)
    db.commit()
    return _redirect("/vlans", msg=f"{label} deleted.")


@app.post("/vlans/{vlan_pk}/ip-reserve")
def reserve_or_release_ip(
    vlan_pk: int,
    ip_address: str = Form(...),
    action: str = Form(...),
    note: str = Form(default=""),
    db: Session = Depends(get_db),
):
    vlan = db.query(VLAN).filter(VLAN.id == vlan_pk).first()
    if not vlan:
        return _redirect("/vlans", err="VLAN not found.")

    rec = (
        db.query(IPAddress)
        .filter(IPAddress.vlan_id == vlan.id, IPAddress.ip_address == ip_address)
        .first()
    )
    if action == "reserve":
        if rec is None:
            rec = IPAddress(
                vlan_id=vlan.id,
                ip_address=ip_address,
                status="Reserved",
                note=note.strip() or "Reserved by admin",
            )
            db.add(rec)
        else:
            rec.status = "Reserved"
            rec.note = note.strip() or rec.note or "Reserved by admin"
        db.commit()
        return _redirect(f"/vlans?vlan_id={vlan.id}", msg=f"{ip_address} marked Reserved.")
    else:
        if rec is not None:
            db.delete(rec)
            db.commit()
        return _redirect(f"/vlans?vlan_id={vlan.id}", msg=f"{ip_address} released to Available.")


@app.post("/vlans/scan-all", response_class=HTMLResponse)
async def scan_all_vlans_route(
    request: Request,
    auth_username: str = Form(default=""),
    auth_password: str = Form(default=""),
    fetch_specs: str = Form(default=""),
    async_job: str = Form(default=""),
    compact: str = Form(default=""),
    selected_vlan_id: str = Form(default=""),
    db: Session = Depends(get_db),
):
    vlans = db.query(VLAN).order_by(VLAN.vlan_id.asc()).all()
    if not vlans:
        raise HTTPException(status_code=404, detail="No VLANs configured")

    do_deep_scan = fetch_specs.lower() in ("on", "true", "1", "yes")
    is_compact = compact == "1"
    sel_vid = int(selected_vlan_id) if selected_vlan_id.isdigit() else vlans[0].id

    if async_job == "1":
        existing = SCAN_JOBS.get(ALL_VLANS_JOB_KEY)
        if existing and existing.get("state") == "running":
            return templates.TemplateResponse(
                request,
                "partials/scan_all_progress.html",
                {"job": existing, "selected_vlan_id": sel_vid},
            )
        total_ips = sum(len(calculate_subnet_info(v.subnet_cidr)["usable_ips"]) for v in vlans)
        job = {
            "state": "running",
            "phase": f"Starting full network scan across {len(vlans)} VLAN(s)...",
            "vlans_done": 0,
            "vlans_total": len(vlans),
            "scanned": 0,
            "total": total_ips,
            "found": 0,
            "pct": 2,
            "summary": "",
            "error": "",
            "compact": is_compact,
        }
        SCAN_JOBS[ALL_VLANS_JOB_KEY] = job
        asyncio.create_task(
            _execute_all_vlans_scan(auth_username, auth_password, do_deep_scan, job=job)
        )
        return templates.TemplateResponse(
            request,
            "partials/scan_all_progress.html",
            {"job": job, "selected_vlan_id": sel_vid},
        )

    result = await _execute_all_vlans_scan(auth_username, auth_password, do_deep_scan)
    db.expire_all()
    vlan = db.query(VLAN).filter(VLAN.id == sel_vid).first() or db.query(VLAN).order_by(VLAN.vlan_id.asc()).first()
    ipam = _build_ipam_rows(db, vlan)
    tpl = "partials/ip_block_map.html" if is_compact else "partials/ip_grid.html"
    resp = templates.TemplateResponse(
        request,
        tpl,
        {
            "selected_vlan": vlan,
            "ipam": ipam,
            "filtered_rows": ipam["rows"],
            "scan_summary": result["summary"],
        },
    )
    return _with_toast(resp, result["summary"], "success")


@app.get("/vlans/scan-all/status", response_class=HTMLResponse)
def scan_all_vlans_status(
    request: Request,
    selected_vlan_id: Optional[str] = Query(default=""),
    compact: str = Query(default="0"),
    db: Session = Depends(get_db),
):
    job = SCAN_JOBS.get(ALL_VLANS_JOB_KEY)
    sel_vid = int(selected_vlan_id) if (selected_vlan_id and selected_vlan_id.isdigit()) else None

    if job and job["state"] == "running":
        return templates.TemplateResponse(
            request,
            "partials/scan_all_progress.html",
            {"job": job, "selected_vlan_id": sel_vid},
        )

    SCAN_JOBS.pop(ALL_VLANS_JOB_KEY, None)
    vlan = (
        db.query(VLAN).filter(VLAN.id == sel_vid).first()
        if sel_vid
        else db.query(VLAN).order_by(VLAN.vlan_id.asc()).first()
    )
    if not vlan:
        return HTMLResponse("")

    ipam = _build_ipam_rows(db, vlan)
    is_compact = (compact == "1") or bool(job and job.get("compact"))
    tpl = "partials/ip_block_map.html" if is_compact else "partials/ip_grid.html"

    if job and job["state"] == "error":
        resp = templates.TemplateResponse(
            request,
            tpl,
            {
                "selected_vlan": vlan,
                "ipam": ipam,
                "filtered_rows": ipam["rows"],
                "scan_summary": f"Scan All VLANs error: {job.get('error')}",
            },
        )
        return _with_toast(resp, f"Scan All VLANs failed: {job.get('error')}", "error")

    summary = job.get("summary") if job else "All VLAN scans completed."
    resp = templates.TemplateResponse(
        request,
        tpl,
        {
            "selected_vlan": vlan,
            "ipam": ipam,
            "filtered_rows": ipam["rows"],
            "scan_summary": summary,
        },
    )
    return _with_toast(resp, summary, "success")


@app.post("/vlans/{vlan_pk}/scan", response_class=HTMLResponse)
async def scan_vlan_route(
    request: Request,
    vlan_pk: int,
    auth_username: str = Form(default=""),
    auth_password: str = Form(default=""),
    fetch_specs: str = Form(default=""),
    async_job: str = Form(default=""),
    compact: str = Form(default=""),
    db: Session = Depends(get_db),
):
    vlan = db.query(VLAN).filter(VLAN.id == vlan_pk).first()
    if not vlan:
        raise HTTPException(status_code=404, detail="VLAN not found")

    do_deep_scan = fetch_specs.lower() in ("on", "true", "1", "yes")
    is_compact = compact == "1"

    if async_job == "1":
        info = calculate_subnet_info(vlan.subnet_cidr)
        job = {
            "state": "running",
            "phase": f"Starting scan on {vlan.subnet_cidr}...",
            "scanned": 0,
            "total": len(info["usable_ips"]),
            "found": 0,
            "pct": 5,
            "summary": "",
            "error": "",
            "compact": is_compact,
        }
        SCAN_JOBS[vlan_pk] = job
        asyncio.create_task(
            _execute_vlan_scan(vlan_pk, auth_username, auth_password, do_deep_scan, job=job)
        )
        return templates.TemplateResponse(
            request,
            "partials/scan_progress.html",
            {"vlan": vlan, "job": job},
        )

    result = await _execute_vlan_scan(vlan_pk, auth_username, auth_password, do_deep_scan)
    db.expire_all()
    vlan = db.query(VLAN).filter(VLAN.id == vlan_pk).first()
    ipam = _build_ipam_rows(db, vlan)
    tpl = "partials/ip_block_map.html" if is_compact else "partials/ip_grid.html"
    resp = templates.TemplateResponse(
        request,
        tpl,
        {
            "selected_vlan": vlan,
            "ipam": ipam,
            "filtered_rows": ipam["rows"],
            "scan_summary": result["summary"],
        },
    )
    return _with_toast(resp, result["summary"], "success")


@app.get("/vlans/{vlan_pk}/scan-status", response_class=HTMLResponse)
def scan_vlan_status(
    request: Request,
    vlan_pk: int,
    db: Session = Depends(get_db),
):
    vlan = db.query(VLAN).filter(VLAN.id == vlan_pk).first()
    if not vlan:
        raise HTTPException(status_code=404, detail="VLAN not found")

    job = SCAN_JOBS.get(vlan_pk)
    if job and job["state"] == "running":
        return templates.TemplateResponse(
            request,
            "partials/scan_progress.html",
            {"vlan": vlan, "job": job},
        )

    SCAN_JOBS.pop(vlan_pk, None)
    ipam = _build_ipam_rows(db, vlan)
    is_compact = bool(job and job.get("compact"))
    tpl = "partials/ip_block_map.html" if is_compact else "partials/ip_grid.html"

    if job and job["state"] == "error":
        resp = templates.TemplateResponse(
            request,
            tpl,
            {
                "selected_vlan": vlan,
                "ipam": ipam,
                "filtered_rows": ipam["rows"],
                "scan_summary": f"Scan error: {job.get('error')}",
            },
        )
        return _with_toast(resp, f"Scan failed: {job.get('error')}", "error")

    summary = job.get("summary") if job else "Scan completed."
    resp = templates.TemplateResponse(
        request,
        tpl,
        {
            "selected_vlan": vlan,
            "ipam": ipam,
            "filtered_rows": ipam["rows"],
            "scan_summary": summary,
        },
    )
    return _with_toast(resp, summary, "success")


@app.get("/vlans/{vlan_pk}/export")
def export_vlan_excel(vlan_pk: int, db: Session = Depends(get_db)):
    vlan = db.query(VLAN).filter(VLAN.id == vlan_pk).first()
    if not vlan:
        raise HTTPException(status_code=404, detail="VLAN not found")

    devices = (
        db.query(Device)
        .options(joinedload(Device.vlan))
        .filter(Device.vlan_id == vlan.id)
        .order_by(Device.ip_address.asc())
        .all()
    )
    ip_records = (
        db.query(IPAddress)
        .filter(IPAddress.vlan_id == vlan.id)
        .order_by(IPAddress.ip_address.asc())
        .all()
    )
    xlsx_bytes = build_inventory_workbook(
        devices=devices,
        discovered_ips=ip_records,
        vlan=vlan,
        sheet_title=f"VLAN {vlan.vlan_id} {vlan.name}",
    )
    safe_vlan = "".join(c for c in vlan.name if c.isalnum() or c in "-_") or "vlan"
    filename = f"NetTrack_VLAN{vlan.vlan_id}_{safe_vlan}.xlsx"
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# Network Devices, Slide-Over Drawer, Hardware Specs & Direct Connect
# ---------------------------------------------------------------------------
def _ip_sort_key(ip_str: str) -> tuple:
    try:
        return (0, int(ipaddress.ip_address(ip_str)))
    except ValueError:
        return (1, ip_str)


@app.get("/devices", response_class=HTMLResponse)
def devices_page(
    request: Request,
    vlan_id: Optional[str] = Query(default=None),
    device_type: str = Query(default="All"),
    status: str = Query(default="All"),
    agent: str = Query(default="All"),
    completeness: str = Query(default="All"),
    view: str = Query(default="cards"),
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=0, le=500),
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    vlans = db.query(VLAN).order_by(VLAN.vlan_id.asc()).all()
    query = db.query(Device).options(joinedload(Device.vlan))

    selected_vlan_id = int(vlan_id) if vlan_id and vlan_id.isdigit() else None
    if selected_vlan_id is not None:
        query = query.filter(Device.vlan_id == selected_vlan_id)
    if device_type != "All":
        query = query.filter(Device.device_type == device_type)
    if status != "All":
        query = query.filter(Device.status == status)
    if q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Device.hostname.ilike(like),
                Device.ip_address.ilike(like),
                Device.mac_address.ilike(like),
                Device.serial_number.ilike(like),
                Device.manufacturer.ilike(like),
                Device.model.ilike(like),
                Device.os_firmware.ilike(like),
                Device.vendor.ilike(like),
                Device.logged_in_user.ilike(like),
                Device.department_location.ilike(like),
                Device.asset_tag.ilike(like),
                Device.installed_software.ilike(like),
                Device.switch_name.ilike(like),
                Device.switch_port.ilike(like),
                Device.switch_vlan.ilike(like),
            )
        )

    devices = query.all()
    live_ids = remote_hub.online_device_ids()
    live_ips = relay.online_ips() | remote_hub.online_ips()

    def _is_agent_live(dev: Device) -> bool:
        return (dev.id in live_ids) or (bool(dev.ip_address) and dev.ip_address in live_ips)

    agent_counts = {
        "connected": sum(1 for d in devices if _is_agent_live(d)),
        "disconnected": sum(1 for d in devices if d.device_type in ("PC", "Server") and not _is_agent_live(d)),
    }
    if agent == "connected":
        devices = [d for d in devices if _is_agent_live(d)]
    elif agent == "disconnected":
        devices = [d for d in devices if d.device_type in ("PC", "Server") and not _is_agent_live(d)]

    # Count completeness tiers before applying completeness filter
    tier_counts = {
        "all": len(devices),
        "full": sum(1 for d in devices if d.completeness_tier == "full"),
        "partial": sum(1 for d in devices if d.completeness_tier == "partial"),
        "basic": sum(1 for d in devices if d.completeness_tier == "basic"),
    }
    if completeness in ("full", "partial", "basic"):
        devices = [d for d in devices if d.completeness_tier == completeness]

    # Sort cleanly by VLAN number then numeric IP address
    devices.sort(key=lambda d: (d.vlan.vlan_id if d.vlan else 9999, _ip_sort_key(d.ip_address)))

    # Count duplicate hostnames across full DB
    all_devs = db.query(Device).all()
    host_groups: Dict[str, int] = {}
    for d in all_devs:
        if d.hostname and not d.hostname.startswith("HOST-"):
            short = d.hostname.split(".")[0].lower()
            host_groups[short] = host_groups.get(short, 0) + 1
    duplicate_host_groups = sum(1 for c in host_groups.values() if c > 1)

    # Compute 30-day repeat-offender ticket counts and active spec-drift alerts across visible devices
    cutoff_30d = _utcnow() - timedelta(days=30)
    recent_tkts = db.query(Ticket).filter(Ticket.created_at >= cutoff_30d).all()
    tkt_by_dev: Dict[int, int] = {}
    tkt_by_ip: Dict[str, int] = {}
    for t in recent_tkts:
        if t.device_id:
            tkt_by_dev[t.device_id] = tkt_by_dev.get(t.device_id, 0) + 1
        elif t.ip_address:
            tkt_by_ip[t.ip_address] = tkt_by_ip.get(t.ip_address, 0) + 1
    repeat_issue_counts: Dict[int, int] = {}
    for d in devices:
        cnt = tkt_by_dev.get(d.id, 0) + tkt_by_ip.get(d.ip_address, 0)
        if cnt >= 3:
            repeat_issue_counts[d.id] = cnt

    cutoff_14d = _utcnow() - timedelta(days=14)
    drift_ev_rows = (
        db.query(DeviceEvent.device_id, DeviceEvent.event_type)
        .filter(
            DeviceEvent.created_at >= cutoff_14d,
            DeviceEvent.event_type.in_(["hardware", "reboot", "low_disk"]),
            DeviceEvent.severity.in_(["warning", "critical"]),
        )
        .all()
    )
    drift_badge_by_dev: Dict[int, str] = {}
    for dev_id_val, ev_type in drift_ev_rows:
        if not dev_id_val:
            continue
        if ev_type == "reboot":
            drift_badge_by_dev[dev_id_val] = "Switch Reboot"
        elif dev_id_val not in drift_badge_by_dev:
            drift_badge_by_dev[dev_id_val] = "RAM Drift" if ev_type == "hardware" else "Low Disk"
    for d in devices:
        if d.critical_disk_alert:
            drift_badge_by_dev[d.id] = "Disk <10%"

    view_mode = "table" if view == "table" else "cards"
    total_filtered = len(devices)
    if per_page and per_page > 0:
        total_pages = max(1, (total_filtered + per_page - 1) // per_page)
        cur_page = min(page, total_pages)
        start_idx = (cur_page - 1) * per_page
        end_idx = start_idx + per_page
        paged_devices = devices[start_idx:end_idx]
        page_start = start_idx + 1 if total_filtered > 0 else 0
        page_end = min(end_idx, total_filtered)
    else:
        total_pages = 1
        cur_page = 1
        paged_devices = devices
        page_start = 1 if total_filtered > 0 else 0
        page_end = total_filtered

    return templates.TemplateResponse(
        request,
        "devices.html",
        {
            **_nav_context(db, request),
            "active_page": "devices",
            "devices": paged_devices,
            "vlans": vlans,
            "device_types": DEVICE_TYPES,
            "selected_vlan_id": selected_vlan_id,
            "selected_type": device_type,
            "selected_status": status,
            "selected_agent": agent,
            "agent_counts": agent_counts,
            "selected_completeness": completeness,
            "view_mode": view_mode,
            "tier_counts": tier_counts,
            "duplicate_host_groups": duplicate_host_groups,
            "repeat_issue_counts": repeat_issue_counts,
            "drift_badge_by_dev": drift_badge_by_dev,
            "q": q,
            "playbooks": list_playbooks(),
            "page": cur_page,
            "per_page": per_page,
            "total_filtered": total_filtered,
            "total_pages": total_pages,
            "page_start": page_start,
            "page_end": page_end,
            "is_windows_host": sys.platform.startswith("win"),
            "msg": msg,
            "err": err,
        },
    )


@app.post("/devices/deduplicate")
def deduplicate_devices(db: Session = Depends(get_db)):
    """Merge duplicate device entries sharing the same short hostname (keeping the richest / online record)."""
    all_devs = db.query(Device).all()
    groups: Dict[str, List[Device]] = {}
    for d in all_devs:
        if d.hostname and not d.hostname.startswith("HOST-"):
            key = d.hostname.split(".")[0].lower()
            groups.setdefault(key, []).append(d)

    merged_count = 0
    merge_fields = [
        "mac_address", "vendor", "department_location", "os_firmware", "os_build",
        "domain_workgroup", "manufacturer", "model", "serial_number", "cpu_model",
        "cpu_cores", "ram_gb", "storage_total_gb", "storage_free_gb", "disk_details",
        "logged_in_user", "uptime", "web_admin_url", "admin_username", "admin_password_enc",
    ]
    for _key, members in groups.items():
        if len(members) < 2:
            continue
        members.sort(
            key=lambda d: (
                1 if d.status == "Online" else 0,
                d.completeness_score,
                d.last_scanned.timestamp() if d.last_scanned else 0,
                d.id,
            ),
            reverse=True,
        )
        keeper = members[0]
        for dup in members[1:]:
            for field_name in merge_fields:
                if not getattr(keeper, field_name) and getattr(dup, field_name):
                    setattr(keeper, field_name, getattr(dup, field_name))
            db.query(Ticket).filter(Ticket.device_id == dup.id).update({"device_id": keeper.id})
            db.delete(dup)
            merged_count += 1

    db.commit()
    if merged_count:
        return _redirect("/devices", msg=f"Merged and removed {merged_count} duplicate device record(s).")
    return _redirect("/devices", msg="No duplicate hostnames found — inventory is already clean.")


@app.get("/devices/{device_id}/label", response_class=HTMLResponse)
def device_qr_label(
    request: Request,
    device_id: int,
    db: Session = Depends(get_db),
):
    """Render a printable Snipe-IT-style QR Code Asset Label linked directly to the ticket portal."""
    device = (
        db.query(Device)
        .options(joinedload(Device.vlan), joinedload(Device.events))
        .filter(Device.id == device_id)
        .first()
    )
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    lan_ip = _get_server_lan_ip()
    port = request.url.port or 8008
    qr_target_url = f"http://{lan_ip}:{port}/submit-ticket?device_id={device.id}"
    qr = segno.make(qr_target_url, error="m")
    svg_buf = io.BytesIO()
    qr.save(svg_buf, kind="svg", xmldecl=False, scale=5, border=1, dark="#0F172A", light="#FFFFFF")
    qr_svg = svg_buf.getvalue().decode("utf-8")

    return templates.TemplateResponse(
        request,
        "asset_label.html",
        {
            "device": device,
            "qr_svg": qr_svg,
            "qr_target_url": qr_target_url,
            "asset_tag": device.asset_tag or f"AST-{device.id:04d}",
        },
    )


@app.post("/vlans/sync-snmp-arp")
async def sync_snmp_arp_macs(db: Session = Depends(get_db)):
    """Walk SNMP ARP tables & Switch Bridge FDB tables to backfill cross-VLAN MACs and physical switch ports."""
    settings = _get_settings(db)
    comms = _get_snmp_communities(settings)
    candidates = set()
    for v in db.query(VLAN).all():
        if v.gateway:
            candidates.add(v.gateway)
    for d in db.query(Device).filter(Device.device_type.in_(["Switch", "Router"])).all():
        candidates.add(d.ip_address)

    merged_arp: Dict[str, str] = {}
    mac_to_switch_port: Dict[str, tuple] = {}
    for target_ip in candidates:
        arp_map = await asyncio.to_thread(snmp_walk_arp_table, target_ip, comms, 0.9)
        if arp_map:
            merged_arp.update(arp_map)
        sw_name, port_map = await asyncio.to_thread(snmp_walk_switch_ports, target_ip, comms, 0.9)
        if port_map:
            dev_obj = db.query(Device).filter(Device.ip_address == target_ip).first()
            label = sw_name or (dev_obj.hostname if dev_obj else target_ip)
            for mac, port_name in port_map.items():
                mac_to_switch_port[mac] = (label, port_name)

    updated_macs = 0
    updated_ports = 0
    all_devices = db.query(Device).all()
    if merged_arp or mac_to_switch_port:
        for dev in all_devices:
            mac = merged_arp.get(dev.ip_address)
            if mac and not dev.mac_address:
                dev.mac_address = mac
                dev.vendor = dev.vendor or lookup_oui_vendor(mac)
                updated_macs += 1
            eff_mac = (dev.mac_address or "").upper()
            if eff_mac and eff_mac in mac_to_switch_port:
                sw_lbl, sw_port = mac_to_switch_port[eff_mac]
                if dev.switch_name != sw_lbl or dev.switch_port != sw_port:
                    dev.switch_name = sw_lbl
                    dev.switch_port = sw_port
                    updated_ports += 1
        if merged_arp:
            for rec in db.query(IPAddress).all():
                mac = merged_arp.get(rec.ip_address)
                if mac and not rec.mac_address:
                    rec.mac_address = mac
                    rec.vendor = rec.vendor or lookup_oui_vendor(mac)
        db.commit()

    if updated_macs or updated_ports:
        return _redirect(
            "/vlans",
            msg=f"SNMP sync enriched {updated_macs} cross-VLAN MAC(s) and mapped {updated_ports} physical switch port(s).",
        )
    return _redirect(
        "/vlans",
        msg=f"Checked {len(candidates)} gateway/switch IP(s) via SNMP ({', '.join(comms)}); no new cross-VLAN ARP MACs or switch ports responded.",
    )


def _build_device_drawer_context(db: Session, device: Device) -> dict:
    """Assemble GLPI-style Ticket History, 30-day repeat-offender warning, and Spec-Drift alerts."""
    t_filters = [Ticket.device_id == device.id]
    if device.ip_address:
        t_filters.append(Ticket.ip_address == device.ip_address)
    device_tickets = (
        db.query(Ticket)
        .options(joinedload(Ticket.assigned_member))
        .filter(or_(*t_filters))
        .order_by(Ticket.created_at.desc())
        .limit(20)
        .all()
    )
    cutoff_30d = _utcnow() - timedelta(days=30)
    tickets_30d_count = 0
    for t in device_tickets:
        dt = t.created_at
        if dt and dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        if dt and dt >= cutoff_30d:
            tickets_30d_count += 1

    server_ip = _get_server_lan_ip()
    agent_url = f"http://{server_ip}:8008/settings/agent-script?host={server_ip}"
    agent_oneliner = (
        f'powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden '
        f'-Command "irm \'{agent_url}\' | iex"'
    )
    return {
        "device": device,
        "device_tickets": device_tickets,
        "tickets_30d_count": tickets_30d_count,
        "repeat_issue_warning": tickets_30d_count >= 3,
        "drift_alerts": device.active_drift_alerts,
        "is_windows_host": sys.platform.startswith("win"),
        "agent_oneliner": agent_oneliner,
        "remote_online_ids": remote_hub.online_device_ids(),
        "relay_online_ips": relay.online_ips() | remote_hub.online_ips(),
        "from_vlan": None,
    }


@app.get("/devices/{device_id}/drawer", response_class=HTMLResponse)
def device_drawer(
    request: Request,
    device_id: int,
    db: Session = Depends(get_db),
):
    device = (
        db.query(Device)
        .options(joinedload(Device.vlan), joinedload(Device.events))
        .filter(Device.id == device_id)
        .first()
    )
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return templates.TemplateResponse(
        request,
        "partials/device_drawer.html",
        _build_device_drawer_context(db, device),
    )


@app.get("/devices/export")
def export_devices_excel(
    vlan_id: Optional[str] = Query(default=None),
    device_type: str = Query(default="All"),
    status: str = Query(default="All"),
    q: str = Query(default=""),
    db: Session = Depends(get_db),
):
    query = db.query(Device).options(joinedload(Device.vlan))
    if vlan_id and vlan_id.isdigit():
        query = query.filter(Device.vlan_id == int(vlan_id))
    if device_type != "All":
        query = query.filter(Device.device_type == device_type)
    if status != "All":
        query = query.filter(Device.status == status)
    if q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Device.hostname.ilike(like),
                Device.ip_address.ilike(like),
                Device.mac_address.ilike(like),
                Device.serial_number.ilike(like),
                Device.switch_name.ilike(like),
                Device.switch_port.ilike(like),
                Device.switch_vlan.ilike(like),
            )
        )

    devices = query.order_by(Device.hostname.asc()).all()
    xlsx_bytes = build_inventory_workbook(devices=devices, sheet_title="All Network Assets")
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="NetTrack_Hardware_Inventory.xlsx"'},
    )


@app.post("/devices")
def create_device(
    hostname: str = Form(...),
    device_type: str = Form(...),
    ip_address: str = Form(...),
    mac_address: str = Form(default=""),
    vlan_id: Optional[str] = Form(default=""),
    department_location: str = Form(default=""),
    os_firmware: str = Form(default=""),
    manufacturer: str = Form(default=""),
    model: str = Form(default=""),
    serial_number: str = Form(default=""),
    status: str = Form(default="Unknown"),
    rdp_username: str = Form(default=""),
    admin_username: str = Form(default=""),
    admin_password: str = Form(default=""),
    ssh_port: int = Form(default=22),
    winrm_port: int = Form(default=5985),
    web_admin_url: str = Form(default=""),
    redirect_to: str = Form(default="/devices"),
    db: Session = Depends(get_db),
):
    try:
        ipaddress.ip_address(ip_address.strip())
    except ValueError:
        return _redirect(redirect_to, err=f"Invalid IP address: {ip_address}")

    parsed_vlan_id = int(vlan_id) if vlan_id and vlan_id.isdigit() else _infer_vlan_id(db, ip_address)
    clean_mac = mac_address.strip().upper().replace("-", ":") or None
    eff_admin_user = admin_username.strip() or rdp_username.strip() or None

    device = Device(
        hostname=hostname.strip(),
        device_type=device_type,
        ip_address=ip_address.strip(),
        mac_address=clean_mac,
        vendor=lookup_oui_vendor(clean_mac),
        vlan_id=parsed_vlan_id,
        department_location=department_location.strip() or None,
        os_firmware=os_firmware.strip() or None,
        manufacturer=manufacturer.strip() or None,
        model=model.strip() or None,
        serial_number=serial_number.strip() or None,
        status=status,
        rdp_username=rdp_username.strip() or eff_admin_user,
        admin_username=eff_admin_user,
        admin_password_enc=encrypt_secret(admin_password),
        ssh_port=ssh_port or 22,
        winrm_port=winrm_port or 5985,
        web_admin_url=web_admin_url.strip() or None,
    )
    db.add(device)
    db.commit()
    return _redirect(redirect_to, msg=f"Device '{device.hostname}' ({device.ip_address}) added.")


@app.post("/devices/{device_id}/edit")
def edit_device(
    device_id: int,
    hostname: str = Form(...),
    device_type: str = Form(...),
    ip_address: str = Form(...),
    mac_address: str = Form(default=""),
    vlan_id: Optional[str] = Form(default=""),
    department_location: str = Form(default=""),
    os_firmware: str = Form(default=""),
    manufacturer: str = Form(default=""),
    model: str = Form(default=""),
    serial_number: str = Form(default=""),
    status: str = Form(default="Unknown"),
    rdp_username: str = Form(default=""),
    admin_username: str = Form(default=""),
    admin_password: str = Form(default=""),
    clear_admin_password: str = Form(default=""),
    ssh_port: int = Form(default=22),
    winrm_port: int = Form(default=5985),
    web_admin_url: str = Form(default=""),
    asset_tag: str = Form(default=""),
    purchase_date: str = Form(default=""),
    warranty_expiry: str = Form(default=""),
    switch_name: str = Form(default=""),
    switch_port: str = Form(default=""),
    db: Session = Depends(get_db),
):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        return _redirect("/devices", err="Device not found.")

    try:
        ipaddress.ip_address(ip_address.strip())
    except ValueError:
        return _redirect("/devices", err=f"Invalid IP address: {ip_address}")

    clean_mac = mac_address.strip().upper().replace("-", ":") or None
    eff_admin_user = admin_username.strip() or rdp_username.strip() or None

    device.hostname = hostname.strip()
    device.device_type = device_type
    device.ip_address = ip_address.strip()
    device.mac_address = clean_mac
    device.vendor = lookup_oui_vendor(clean_mac) or device.vendor
    device.vlan_id = int(vlan_id) if vlan_id and vlan_id.isdigit() else None
    device.department_location = department_location.strip() or None
    device.os_firmware = os_firmware.strip() or None
    device.manufacturer = manufacturer.strip() or None
    device.model = model.strip() or None
    device.serial_number = serial_number.strip() or None
    device.status = status
    device.rdp_username = rdp_username.strip() or eff_admin_user
    device.admin_username = eff_admin_user
    if clear_admin_password == "on":
        device.admin_password_enc = None
    elif admin_password.strip():
        device.admin_password_enc = encrypt_secret(admin_password)
    device.ssh_port = ssh_port or 22
    device.winrm_port = winrm_port or 5985
    device.web_admin_url = web_admin_url.strip() or None
    device.asset_tag = asset_tag.strip() or None
    device.purchase_date = purchase_date.strip() or None
    device.warranty_expiry = warranty_expiry.strip() or None
    device.switch_name = switch_name.strip() or None
    device.switch_port = switch_port.strip() or None
    db.commit()
    return _redirect("/devices", msg=f"Device '{device.hostname}' updated.")


@app.post("/devices/{device_id}/delete")
def delete_device(device_id: int, db: Session = Depends(get_db)):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        return _redirect("/devices", err="Device not found.")
    name = device.hostname
    db.delete(device)
    db.commit()
    return _redirect("/devices", msg=f"Device '{name}' removed.")


@app.post("/devices/{device_id}/refresh-specs")
@app.post("/devices/{device_id}/fetch-specs")
async def fetch_device_specs_route(
    request: Request,
    device_id: int,
    override_username: str = Form(default=""),
    override_password: str = Form(default=""),
    save_credentials: str = Form(default=""),
    db: Session = Depends(get_db),
):
    device = (
        db.query(Device)
        .options(joinedload(Device.vlan), joinedload(Device.events))
        .filter(Device.id == device_id)
        .first()
    )
    if not device:
        if request.headers.get("HX-Request"):
            raise HTTPException(status_code=404, detail="Device not found")
        return _redirect("/devices", err="Device not found.")

    global_creds = _get_global_creds(db)
    cred_candidates = resolve_credential_candidates(
        device=device,
        vlan=device.vlan,
        override_user=override_username,
        override_pass=override_password,
        global_creds=global_creds,
    )
    cred_source = cred_candidates[0][2] if cred_candidates else "None"

    if save_credentials == "on" and override_username.strip():
        device.admin_username = override_username.strip()
        if not device.rdp_username:
            device.rdp_username = override_username.strip()
    if save_credentials == "on" and override_password.strip():
        device.admin_password_enc = encrypt_secret(override_password)

    snmp_comms = _get_snmp_communities(_get_settings(db))
    specs = await collect_device_specs(
        ip=device.ip_address,
        device_type=device.device_type,
        ssh_port=device.ssh_port or 22,
        winrm_port=device.winrm_port or 5985,
        credentials=cred_candidates,
        snmp_communities=snmp_comms,
        known_open_ports=parse_open_ports_csv(device.open_ports),
    )
    now = _utcnow()
    _apply_specs_to_device(device, specs, now, db=db)
    db.commit()
    db.refresh(device)

    if specs.method in ("WinRM", "WMI/DCOM", "SSH", "SNMP"):
        toast_msg = f"Re-scanned specs for '{device.hostname}' via {specs.method}."
        toast_type = "success"
    elif specs.alive:
        toast_msg = f"'{device.hostname}' reachable ({specs.method}: {device.open_ports or 'ICMP'}). {specs.error or ''}"
        toast_type = "info"
    else:
        toast_msg = f"Could not collect specs for '{device.hostname}': {specs.error or 'Host unreachable.'}"
        toast_type = "error"

    if request.headers.get("HX-Request"):
        resp = templates.TemplateResponse(
            request,
            "partials/device_drawer.html",
            _build_device_drawer_context(db, device),
        )
        return _with_toast(resp, toast_msg, toast_type)

    if toast_type == "error":
        return _redirect("/devices", err=toast_msg)
    return _redirect("/devices", msg=toast_msg)


@app.get("/devices/{device_id}/rdp")
def download_rdp_file(device_id: int, db: Session = Depends(get_db)):
    device = (
        db.query(Device)
        .options(joinedload(Device.vlan), joinedload(Device.events))
        .filter(Device.id == device_id)
        .first()
    )
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    resolved_user, _pass, _src = resolve_credentials(
        device=device, vlan=device.vlan, global_creds=_get_global_creds(db)
    )
    rdp_user = device.rdp_username or resolved_user

    lines = [
        f"full address:s:{device.ip_address}",
        "prompt for credentials:i:1",
        "administrative session:i:0",
        "screen mode id:i:2",
        "use multimon:i:0",
        "desktopwidth:i:1920",
        "desktopheight:i:1080",
        "session bpp:i:32",
        "compression:i:1",
        "audiomode:i:0",
        "redirectclipboard:i:1",
        "autoreconnection enabled:i:1",
    ]
    if rdp_user:
        lines.append(f"username:s:{rdp_user}")

    content = "\r\n".join(lines) + "\r\n"
    safe_name = "".join(c for c in device.hostname if c.isalnum() or c in "-_") or "remote"
    return Response(
        content=content,
        media_type="application/x-rdp",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}.rdp"'},
    )


async def _cleanup_cmdkey_later(target_ip: str, delay_sec: int = 25) -> None:
    await asyncio.sleep(delay_sec)
    try:
        await asyncio.to_thread(
            subprocess.run,
            ["cmdkey", f"/delete:TERMSRV/{target_ip}"],
            capture_output=True,
            check=False,
        )
    except Exception:
        pass


@app.post("/devices/{device_id}/rdp-launch")
async def launch_rdp_with_creds(
    request: Request,
    device_id: int,
    override_username: str = Form(default=""),
    override_password: str = Form(default=""),
    db: Session = Depends(get_db),
):
    device = (
        db.query(Device)
        .options(joinedload(Device.vlan), joinedload(Device.events))
        .filter(Device.id == device_id)
        .first()
    )
    if not device:
        return _redirect("/devices", err="Device not found.")

    is_htmx = bool(request.headers.get("HX-Request"))

    if not sys.platform.startswith("win"):
        err_msg = "1-Click mstsc.exe launch requires running natively on Windows. Use '.rdp' download instead."
        if is_htmx:
            return _with_toast(HTMLResponse(""), err_msg, "error")
        return _redirect("/devices", err=err_msg)

    eff_user, eff_pass, _src = resolve_credentials(
        device=device,
        vlan=device.vlan,
        override_user=override_username,
        override_pass=override_password,
        global_creds=_get_global_creds(db),
    )
    if not eff_user or not eff_pass:
        err_msg = f"No saved or VLAN default admin password for '{device.hostname}'."
        if is_htmx:
            return _with_toast(HTMLResponse(""), err_msg, "error")
        return _redirect("/devices", err=err_msg)

    target_ip = device.ip_address
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    cmdkey_res = await asyncio.to_thread(
        subprocess.run,
        ["cmdkey", f"/generic:TERMSRV/{target_ip}", f"/user:{eff_user}", f"/pass:{eff_pass}"],
        capture_output=True,
        text=True,
        creationflags=creation_flags,
        check=False,
    )
    if cmdkey_res.returncode != 0:
        err_msg = f"cmdkey failed: {cmdkey_res.stderr or cmdkey_res.stdout}"
        if is_htmx:
            return _with_toast(HTMLResponse(""), err_msg, "error")
        return _redirect("/devices", err=err_msg)

    tmp_dir = DATA_DIR / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(c for c in device.hostname if c.isalnum() or c in "-_") or "remote"
    rdp_path = tmp_dir / f"{safe_name}.rdp"
    rdp_path.write_text(
        "\r\n".join(
            [
                f"full address:s:{target_ip}",
                f"username:s:{eff_user}",
                "prompt for credentials:i:0",
                "screen mode id:i:2",
                "redirectclipboard:i:1",
                "autoreconnection enabled:i:1",
            ]
        )
        + "\r\n",
        encoding="utf-8",
    )

    subprocess.Popen(["mstsc.exe", str(rdp_path)])
    asyncio.create_task(_cleanup_cmdkey_later(target_ip, delay_sec=25))

    ok_msg = f"Launched mstsc.exe for '{device.hostname}' ({target_ip}) as '{eff_user}'."
    if is_htmx:
        return _with_toast(HTMLResponse(""), ok_msg, "success")
    return _redirect("/devices", msg=ok_msg)


@app.post("/devices/{device_id}/run-command", response_class=HTMLResponse)
async def run_device_command_route(
    request: Request,
    device_id: int,
    command: str = Form(...),
    override_username: str = Form(default=""),
    override_password: str = Form(default=""),
    db: Session = Depends(get_db),
):
    device = (
        db.query(Device)
        .options(joinedload(Device.vlan), joinedload(Device.events))
        .filter(Device.id == device_id)
        .first()
    )
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    eff_user, eff_pass, _src = resolve_credentials(
        device=device,
        vlan=device.vlan,
        override_user=override_username,
        override_pass=override_password,
        global_creds=_get_global_creds(db),
    )
    if not eff_user or not eff_pass:
        return templates.TemplateResponse(
            request,
            "partials/terminal_output.html",
            {
                "ok": False,
                "method": "Auth Required",
                "command": command,
                "stdout": "",
                "stderr": "No admin username/password stored for this device or VLAN. Save credentials in Credentials Vault or enter overrides.",
            },
        )

    ok, method, stdout, stderr = await run_remote_command(
        ip=device.ip_address,
        device_type=device.device_type,
        command=command.strip(),
        username=eff_user,
        password=eff_pass,
        ssh_port=device.ssh_port or 22,
        winrm_port=device.winrm_port or 5985,
    )
    return templates.TemplateResponse(
        request,
        "partials/terminal_output.html",
        {
            "ok": ok,
            "method": method,
            "command": command,
            "stdout": stdout,
            "stderr": stderr,
        },
    )


@app.post("/devices/{device_id}/ping", response_class=HTMLResponse)
async def ping_device_route(
    request: Request,
    device_id: int,
    db: Session = Depends(get_db),
):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    port_set = {22, 80, 135, 443, 445, 3389, 5985, device.ssh_port or 22, device.winrm_port or 5985}
    if device.web_admin_url:
        try:
            parsed_port = urlparse(device.web_admin_url).port
            if parsed_port:
                port_set.add(parsed_port)
        except ValueError:
            pass
    ports_to_check = sorted(port_set)

    probe = await probe_single_host(device.ip_address, ports=ports_to_check, resolve_dns=False)

    device.status = "Online" if probe.alive else "Offline"
    device.last_checked = _utcnow()
    if probe.mac_address and not device.mac_address:
        device.mac_address = probe.mac_address
        device.vendor = device.vendor or lookup_oui_vendor(probe.mac_address)
    if probe.open_ports:
        device.open_ports = ", ".join(map(str, probe.open_ports))
    db.commit()

    resp = templates.TemplateResponse(
        request,
        "partials/ping_result.html",
        {
            "device": device,
            "probe": probe,
        },
    )
    state_label = f"Online ({probe.latency_ms}ms)" if probe.alive and probe.latency_ms else ("Online" if probe.alive else "Offline")
    return _with_toast(
        resp,
        f"Ping {device.hostname} ({device.ip_address}): {state_label}",
        "success" if probe.alive else "error",
    )


# ---------------------------------------------------------------------------
# Credentials Vault & Settings
# ---------------------------------------------------------------------------
@app.get("/vault", response_class=HTMLResponse)
def credentials_vault_page(
    request: Request,
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    vlans = db.query(VLAN).order_by(VLAN.vlan_id.asc()).all()
    devices = (
        db.query(Device)
        .options(joinedload(Device.vlan))
        .order_by(Device.hostname.asc())
        .all()
    )
    key_source = (
        "NETTRACK_FERNET_KEY environment variable"
        if os.getenv("NETTRACK_FERNET_KEY", "").strip()
        else str(KEY_FILE)
    )
    return templates.TemplateResponse(
        request,
        "vault.html",
        {
            **_nav_context(db, request),
            "active_page": "vault",
            "vlans": vlans,
            "devices": devices,
            "global_vault": _get_global_vault(db),
            "key_source": key_source,
            "msg": msg,
            "err": err,
        },
    )


@app.post("/vault/global")
async def update_vault_global_creds(
    request: Request,
    db: Session = Depends(get_db),
):
    form = await request.form()
    for key, u_key, p_key, _label, _hint in GLOBAL_VAULT_SLOTS:
        u_val = str(form.get(u_key, "")).strip() or None
        p_val = str(form.get(p_key.replace("_enc", ""), "")).strip()
        clear_val = str(form.get(f"clear_{key}_password", ""))
        _set_setting(db, u_key, u_val)
        if clear_val == "on":
            _set_setting(db, p_key, None)
        elif p_val:
            _set_setting(db, p_key, encrypt_secret(p_val))

    db.commit()
    return _redirect("/vault", msg="Saved encrypted global credentials (tried automatically across all VLANs, PCs, and switches).")


@app.post("/vault/vlan/{vlan_pk}")
def update_vault_vlan_creds(
    vlan_pk: int,
    default_admin_user: str = Form(default=""),
    default_admin_password: str = Form(default=""),
    clear_password: str = Form(default=""),
    db: Session = Depends(get_db),
):
    vlan = db.query(VLAN).filter(VLAN.id == vlan_pk).first()
    if not vlan:
        return _redirect("/vault", err="VLAN not found.")

    vlan.default_admin_user = default_admin_user.strip() or None
    if clear_password == "on":
        vlan.default_admin_password_enc = None
    elif default_admin_password.strip():
        vlan.default_admin_password_enc = encrypt_secret(default_admin_password)
    db.commit()
    return _redirect("/vault", msg=f"Updated encrypted default credentials for VLAN {vlan.vlan_id} ({vlan.name}).")


@app.post("/vault/device/{device_id}")
def update_vault_device_creds(
    device_id: int,
    admin_username: str = Form(default=""),
    admin_password: str = Form(default=""),
    clear_password: str = Form(default=""),
    db: Session = Depends(get_db),
):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        return _redirect("/vault", err="Device not found.")

    cleaned_user = admin_username.strip() or None
    device.admin_username = cleaned_user
    if cleaned_user and not device.rdp_username:
        device.rdp_username = cleaned_user
    if clear_password == "on":
        device.admin_password_enc = None
    elif admin_password.strip():
        device.admin_password_enc = encrypt_secret(admin_password)
    db.commit()
    return _redirect("/vault", msg=f"Updated encrypted credentials for '{device.hostname}'.")


@app.get("/settings", response_class=HTMLResponse)
def settings_page(
    request: Request,
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    settings = _get_settings(db)
    db_size_kb = get_database_size_kb()
    winrm_oneliner = (
        'Enable-PSRemoting -Force; '
        'Set-Item WSMan:\\localhost\\Service\\Auth\\Basic -Value $true; '
        'Set-Item WSMan:\\localhost\\Service\\AllowUnencrypted -Value $true; '
        'New-NetFirewallRule -DisplayName "WinRM HTTP 5985" -Direction Inbound -LocalPort 5985 -Protocol TCP -Action Allow -ErrorAction SilentlyContinue'
    )
    server_ip = _get_server_lan_ip()
    agent_url = f"http://{server_ip}:8008/settings/agent-script?host={server_ip}"
    agent_oneliner = (
        f'powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden '
        f'-Command "irm \'{agent_url}\' | iex"'
    )
    remote_script_url = f"http://{server_ip}:8008/settings/remote-agent-script?host={server_ip}"
    remote_oneliner = (
        f'powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden '
        f'-Command "$p=Join-Path $env:TEMP \'NetTrack_Remote_Agent.ps1\'; irm \'{remote_script_url}\' -OutFile $p; & $p -Install"'
    )
    _get_or_create_remote_token(db)
    return templates.TemplateResponse(
        request,
        "settings.html",
        {
            **_nav_context(db, request),
            "active_page": "settings",
            "settings": settings,
            "python_version": platform.python_version(),
            "os_platform": f"{platform.system()} {platform.release()}",
            "is_windows_host": sys.platform.startswith("win"),
            "database_url": mask_database_url(DATABASE_URL),
            "db_size_kb": db_size_kb,
            "key_source": str(KEY_FILE),
            "winrm_oneliner": winrm_oneliner,
            "agent_oneliner": agent_oneliner,
            "remote_oneliner": remote_oneliner,
            "remote_agents_online": remote_hub.summary_list(),
            "backups": list_backups(),
            "backups_dir": str(get_backups_dir()),
            "notify_configured": has_any_channel_configured(settings),
            "has_telegram_token": bool(settings.get("notify_telegram_token_enc")),
            "has_smtp_password": bool(settings.get("notify_smtp_pass_enc")),
            "auto_scan_state": AUTO_SCAN_STATE,
            "msg": msg,
            "err": err,
        },
    )


class AgentCheckinPayload(BaseModel):
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    domain_workgroup: Optional[str] = None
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
    disk_details: Optional[str] = None
    logged_in_user: Optional[str] = None
    uptime: Optional[str] = None
    installed_software: Optional[List[dict]] = None


@app.post("/api/agent/checkin")
async def agent_checkin(
    payload: AgentCheckinPayload,
    request: Request,
    db: Session = Depends(get_db),
):
    """Zero-password endpoint allowing any Windows PC / user logon script to report hardware specs."""
    client_ip = (payload.ip_address or "").strip() or _extract_client_ip(request)
    now = _utcnow()

    inferred_vlan_id = _infer_vlan_id(db, client_ip)
    dev = db.query(Device).filter(Device.ip_address == client_ip).first()
    if dev is None and payload.hostname:
        dev = db.query(Device).filter(Device.hostname == payload.hostname.strip()).first()

    inferred_type = "Server" if (payload.os_firmware and "server" in payload.os_firmware.lower()) else "PC"
    if dev is None:
        dev = Device(
            hostname=(payload.hostname or f"HOST-{client_ip.replace('.', '-')}").strip(),
            device_type=inferred_type,
            ip_address=client_ip,
            vlan_id=inferred_vlan_id,
        )
        db.add(dev)
    else:
        dev.ip_address = client_ip
        if inferred_vlan_id and not dev.vlan_id:
            dev.vlan_id = inferred_vlan_id

    mac = payload.mac_address.strip().replace("-", ":").upper() if payload.mac_address else None
    specs = CollectedSpecs(
        ip_address=client_ip,
        alive=True,
        method="Agent Push",
        error=None,
        hostname=payload.hostname.strip() if payload.hostname else dev.hostname,
        mac_address=mac,
        vendor=lookup_oui_vendor(mac) or payload.manufacturer,
        domain_workgroup=payload.domain_workgroup,
        os_firmware=payload.os_firmware,
        os_build=str(payload.os_build) if payload.os_build else None,
        manufacturer=payload.manufacturer,
        model=payload.model,
        serial_number=payload.serial_number,
        cpu_model=payload.cpu_model,
        cpu_cores=payload.cpu_cores,
        ram_gb=payload.ram_gb,
        storage_total_gb=payload.storage_total_gb,
        storage_free_gb=payload.storage_free_gb,
        disk_details=payload.disk_details,
        logged_in_user=payload.logged_in_user,
        uptime=payload.uptime,
        installed_software=payload.installed_software,
        suggested_device_type=inferred_type,
    )
    db.flush()
    _apply_specs_to_device(dev, specs, now, db=db)
    dev.last_scan_error = None

    if dev.vlan_id:
        ip_rec = (
            db.query(IPAddress)
            .filter(IPAddress.vlan_id == dev.vlan_id, IPAddress.ip_address == client_ip)
            .first()
        )
        if ip_rec is None:
            db.add(
                IPAddress(
                    vlan_id=dev.vlan_id,
                    ip_address=client_ip,
                    status="Used",
                    mac_address=dev.mac_address,
                    vendor=dev.vendor,
                    hostname=dev.hostname,
                    note="Reported by NetTrack Agent",
                    last_seen=now,
                )
            )
        else:
            if ip_rec.status != "Reserved":
                ip_rec.status = "Used"
            if dev.mac_address:
                ip_rec.mac_address = dev.mac_address
            if dev.vendor:
                ip_rec.vendor = dev.vendor
            if dev.hostname:
                ip_rec.hostname = dev.hostname
            ip_rec.last_seen = now

    db.commit()
    db.refresh(dev)
    return JSONResponse(
        {
            "ok": True,
            "device_id": dev.id,
            "hostname": dev.hostname,
            "ip_address": dev.ip_address,
            "vlan_id": dev.vlan_id,
        }
    )


@app.get("/settings/agent-script")
def download_agent_script(
    request: Request,
    host: str = Query(default=""),
):
    """Download a zero-password PowerShell inventory script (supports -Install for daily/logon auto check-in)."""
    clean_host = host.strip()
    port = request.url.port or 8008
    if clean_host:
        checkin_url = f"http://{clean_host}:{port}/api/agent/checkin"
    else:
        checkin_url = f"http://{_get_server_lan_ip()}:{port}/api/agent/checkin"

    script = f'''# NetTrack Universal Windows Inventory Agent (Works for ALL PCs & ALL Users — No Admin Password Needed)
# Run directly once, deploy via AD GPO Logon/Startup Script, or pass -Install to register a silent auto check-in task.
param([switch]$Install)
$ErrorActionPreference = 'SilentlyContinue'
$ServerUrl = '{checkin_url}'

if ($Install) {{
    $installDir = Join-Path $env:LOCALAPPDATA 'NetTrack'
    if (-not (Test-Path $installDir)) {{ New-Item -ItemType Directory -Path $installDir -Force | Out-Null }}
    $destPath = Join-Path $installDir 'NetTrack_Inventory_Agent.ps1'
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {{
        Copy-Item -LiteralPath $PSCommandPath -Destination $destPath -Force
    }} else {{
        $scriptUrl = $ServerUrl -replace '/api/agent/checkin$', '/settings/agent-script'
        Invoke-WebRequest -Uri $scriptUrl -OutFile $destPath -UseBasicParsing -TimeoutSec 10
    }}
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$destPath`""
    $t1 = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\\$env:USERNAME"
    $t2 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 6)
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName 'NetTrack Inventory Check-In' -Action $act -Trigger @($t1, $t2) -Settings $set -Force | Out-Null
}}

$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$cpus = @(Get-CimInstance Win32_Processor)
$bios = Get-CimInstance Win32_BIOS
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")
$nics = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True")

$ipAddr = $null
$macAddr = $null
foreach ($n in $nics) {{
    $v4 = @($n.IPAddress | Where-Object {{ $_ -match '^\\d+\\.\\d+\\.\\d+\\.\\d+$' -and $_ -notlike '127.*' -and $_ -notlike '169.254.*' }}) | Select-Object -First 1
    if ($v4) {{
        $ipAddr = $v4
        if ($n.MACAddress) {{ $macAddr = $n.MACAddress.Trim().Replace('-', ':').ToUpper() }}
        break
    }}
}}

$cpuName = ($cpus | Select-Object -First 1 -ExpandProperty Name)
if ($cpuName) {{ $cpuName = $cpuName.Trim() }}
$cores = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
$ramGb = if ($cs.TotalPhysicalMemory) {{ [math]::Round($cs.TotalPhysicalMemory / 1GB, 2) }} else {{ $null }}

$totalDiskBytes = ($disks | Measure-Object -Property Size -Sum).Sum
$freeDiskBytes = ($disks | Measure-Object -Property FreeSpace -Sum).Sum
$totalDiskGb = if ($totalDiskBytes) {{ [math]::Round($totalDiskBytes / 1GB, 2) }} else {{ $null }}
$freeDiskGb = if ($freeDiskBytes) {{ [math]::Round($freeDiskBytes / 1GB, 2) }} else {{ $null }}

$diskList = @()
foreach ($d in $disks) {{
    if ($d.Size -gt 0) {{
        $dTot = [math]::Round($d.Size / 1GB, 1)
        $dFree = [math]::Round($d.FreeSpace / 1GB, 1)
        $diskList += "$($d.DeviceID) $dFree/$dTot GB free"
    }}
}}

$uptimeStr = $null
if ($os.LastBootUpTime) {{
    $span = (Get-Date) - $os.LastBootUpTime
    $uptimeStr = "{{0}}d {{1}}h {{2}}m" -f $span.Days, $span.Hours, $span.Minutes
}}

$domainWg = if ($cs.PartOfDomain) {{ $cs.Domain }} else {{ $cs.Workgroup }}
$loggedUser = if ($cs.UserName) {{ $cs.UserName }} else {{ "$env:USERDOMAIN\\$env:USERNAME" }}

$swList = @()
$seenSw = @{{}}
foreach ($rp in @('HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', 'HKLM:\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')) {{
    foreach ($item in (Get-ItemProperty $rp -ErrorAction SilentlyContinue)) {{
        if ($item.DisplayName -and -not $seenSw.ContainsKey($item.DisplayName)) {{
            $seenSw[$item.DisplayName] = $true
            $swList += [ordered]@{{
                name      = $item.DisplayName.Trim()
                version   = if ($item.DisplayVersion) {{ $item.DisplayVersion.Trim() }} else {{ '' }}
                publisher = if ($item.Publisher) {{ $item.Publisher.Trim() }} else {{ '' }}
            }}
        }}
    }}
}}
$swList = @($swList | Sort-Object {{ $_.name }} | Select-Object -First 60)

$payload = [ordered]@{{
    hostname           = if ($cs.Name) {{ $cs.Name }} else {{ $env:COMPUTERNAME }}
    ip_address         = $ipAddr
    mac_address        = $macAddr
    domain_workgroup   = $domainWg
    os_firmware        = if ($os.Caption) {{ $os.Caption.Trim() }} else {{ $null }}
    os_build           = $os.BuildNumber
    manufacturer       = if ($cs.Manufacturer) {{ $cs.Manufacturer.Trim() }} else {{ $null }}
    model              = if ($cs.Model) {{ $cs.Model.Trim() }} else {{ $null }}
    serial_number      = if ($bios.SerialNumber) {{ $bios.SerialNumber.Trim() }} else {{ $null }}
    cpu_model          = $cpuName
    cpu_cores          = if ($cores) {{ [int]$cores }} else {{ $null }}
    ram_gb             = $ramGb
    storage_total_gb   = $totalDiskGb
    storage_free_gb    = $freeDiskGb
    disk_details       = ($diskList -join '; ')
    logged_in_user     = $loggedUser
    uptime             = $uptimeStr
    installed_software = $swList
}} | ConvertTo-Json -Depth 4 -Compress

Invoke-RestMethod -Uri $ServerUrl -Method Post -ContentType 'application/json; charset=utf-8' -Body $payload -TimeoutSec 10 | Out-Null
'''
    return Response(
        content=script,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="NetTrack_Inventory_Agent.ps1"'},
    )


@app.get("/settings/agent-installer")
def download_agent_installer(
    request: Request,
    host: str = Query(default=""),
):
    """Download a 1-click Windows .bat installer that sends specs immediately & installs silent auto check-in."""
    clean_host = host.strip() or _get_server_lan_ip()
    port = request.url.port or 8008
    script_url = f"http://{clean_host}:{port}/settings/agent-script?host={clean_host}"
    bat = (
        "@echo off\r\n"
        "title NetTrack Inventory Agent Setup\r\n"
        "echo Sending this PC's hardware inventory to NetTrack and configuring silent auto check-in...\r\n"
        f'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$p = Join-Path $env:TEMP \'NetTrack_Inventory_Agent.ps1\'; Invoke-WebRequest -Uri \'{script_url}\' -OutFile $p -UseBasicParsing; & $p -Install"\r\n'
        "echo Done! This PC is now registered in NetTrack.\r\n"
        "timeout /t 3 >nul\r\n"
    )
    return Response(
        content=bat,
        media_type="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="Install_NetTrack_Agent.bat"'},
    )


@app.get("/settings/client-shortcut")
def download_client_shortcut(
    request: Request,
    host: str = Query(default=""),
):
    clean_host = host.strip()
    if clean_host:
        port = request.url.port or 8008
        target_url = f"http://{clean_host}:{port}/submit-ticket"
    else:
        target_url = _client_portal_url(request)

    content = f"[InternetShortcut]\r\nURL={target_url}\r\nIconIndex=0\r\n"
    return Response(
        content=content,
        media_type="application/internet-shortcut",
        headers={"Content-Disposition": 'attachment; filename="IT_Support_Portal.url"'},
    )


@app.post("/settings")
def save_settings(
    scan_concurrency: int = Form(default=64),
    default_winrm_port: int = Form(default=5985),
    default_ssh_port: int = Form(default=22),
    default_full_spec_scan: str = Form(default=""),
    snmp_communities: str = Form(default="public"),
    auto_scan_interval_minutes: int = Form(default=60),
    sla_urgent_minutes: int = Form(default=30),
    sla_high_minutes: int = Form(default=120),
    sla_medium_minutes: int = Form(default=480),
    sla_low_minutes: int = Form(default=1440),
    db: Session = Depends(get_db),
):
    clean_interval = max(0, min(auto_scan_interval_minutes, 1440))
    updates = {
        "scan_concurrency": str(max(8, min(scan_concurrency, 128))),
        "default_winrm_port": str(default_winrm_port or 5985),
        "default_ssh_port": str(default_ssh_port or 22),
        "default_full_spec_scan": "true" if default_full_spec_scan == "on" else "false",
        "snmp_communities": snmp_communities.strip() or "public",
        "auto_scan_interval_minutes": str(clean_interval),
        "sla_urgent_minutes": str(max(5, min(sla_urgent_minutes, 10080))),
        "sla_high_minutes": str(max(5, min(sla_high_minutes, 10080))),
        "sla_medium_minutes": str(max(10, min(sla_medium_minutes, 20160))),
        "sla_low_minutes": str(max(15, min(sla_low_minutes, 43200))),
    }
    for k, v in updates.items():
        row = db.query(AppSetting).filter(AppSetting.key == k).first()
        if row:
            row.value = v
        else:
            db.add(AppSetting(key=k, value=v))
    db.commit()
    AUTO_SCAN_STATE["interval_minutes"] = clean_interval
    if clean_interval <= 0:
        AUTO_SCAN_STATE["next_run_at"] = None
    _sync_sla_targets_from_settings(db)
    return _redirect("/settings", msg="Scanner, SLA timers, SNMP, and auto-scan schedule saved.")


@app.post("/settings/admin-auth")
def update_admin_auth_settings(
    action: str = Form(...),
    admin_username: str = Form(default="admin"),
    admin_password: str = Form(default=""),
    confirm_password: str = Form(default=""),
    db: Session = Depends(get_db),
):
    if action == "disable":
        _set_setting(db, "admin_auth_enabled", "false")
        db.commit()
        resp = _redirect("/settings", msg="IT Admin Login disabled — console is open on LAN.")
        resp.delete_cookie(SESSION_COOKIE_NAME)
        return resp

    clean_user = (admin_username.strip().lower() or "admin")
    settings = _get_settings(db)
    existing_hash = settings.get("admin_password_hash") or ""

    if action == "enable":
        new_hash = None
        if admin_password.strip():
            if len(admin_password) < 6:
                return _redirect("/settings", err="Admin password must be at least 6 characters.")
            if confirm_password and admin_password != confirm_password:
                return _redirect("/settings", err="Admin password and confirmation do not match.")
            new_hash = hash_admin_password(admin_password)
            _set_setting(db, "admin_password_hash", new_hash)
        elif not existing_hash and db.query(StaffUser).filter(func.lower(StaffUser.role) == "admin", StaffUser.is_active == True).count() == 0:
            return _redirect("/settings", err="Please enter an IT staff password (at least 6 characters) to enable login.")

        # Ensure matching Admin account exists in staff_users
        staff = db.query(StaffUser).filter(StaffUser.username == clean_user).first()
        if staff is None and (new_hash or existing_hash):
            staff = StaffUser(
                username=clean_user,
                full_name="IT Administrator",
                role="admin",
                password_hash=new_hash or existing_hash,
                is_active=True,
            )
            db.add(staff)
            db.flush()
        elif staff is not None:
            staff.is_active = True
            staff.role = "admin"
            if new_hash:
                staff.password_hash = new_hash

        _set_setting(db, "admin_username", clean_user)
        _set_setting(db, "admin_auth_enabled", "true")
        db.commit()

        token = create_session_token(
            username=staff.username if staff else clean_user,
            role="admin",
            full_name=staff.full_name if staff else "IT Administrator",
            user_id=staff.id if staff else None,
        )
        resp = _redirect("/settings", msg=f"IT Admin Login enabled for '{clean_user}'. Client Portal & Agent remain public.")
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=86400,
            httponly=True,
            samesite="lax",
        )
        return resp

    if action == "change_password":
        if len(admin_password) < 6:
            return _redirect("/settings", err="New password must be at least 6 characters.")
        if admin_password != confirm_password:
            return _redirect("/settings", err="New password and confirmation do not match.")
        new_hash = hash_admin_password(admin_password)
        _set_setting(db, "admin_username", clean_user)
        _set_setting(db, "admin_password_hash", new_hash)
        staff = db.query(StaffUser).filter(StaffUser.username == clean_user).first()
        if staff is None:
            staff = StaffUser(
                username=clean_user,
                full_name="IT Administrator",
                role="admin",
                password_hash=new_hash,
                is_active=True,
            )
            db.add(staff)
            db.flush()
        else:
            staff.password_hash = new_hash
            staff.is_active = True
            staff.role = "admin"
        db.commit()
        token = create_session_token(
            username=staff.username,
            role="admin",
            full_name=staff.full_name,
            user_id=staff.id,
        )
        resp = _redirect("/settings", msg=f"Updated IT Admin login credentials for '{clean_user}'.")
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=86400,
            httponly=True,
            samesite="lax",
        )
        return resp

    return _redirect("/settings", err="Unknown authentication action.")


# ---------------------------------------------------------------------------
# Multi-User IT Staff Accounts & Role-Based Access Management (/users)
# ---------------------------------------------------------------------------
STAFF_ROLES = ["admin", "manager", "technician", "viewer"]


@app.get("/users", response_class=HTMLResponse)
def users_page(
    request: Request,
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    _user: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    users = db.query(StaffUser).order_by(StaffUser.role.asc(), StaffUser.username.asc()).all()
    return templates.TemplateResponse(
        request,
        "users.html",
        {
            **_nav_context(db, request),
            "active_page": "users",
            "users": users,
            "roles": STAFF_ROLES,
            "msg": msg,
            "err": err,
        },
    )


@app.post("/users")
def create_staff_user(
    request: Request,
    username: str = Form(...),
    full_name: str = Form(...),
    role: str = Form(default="technician"),
    password: str = Form(...),
    confirm_password: str = Form(...),
    current_user: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    clean_u = "".join(c for c in username.strip().lower() if c.isalnum() or c in "._-")
    if not clean_u or len(clean_u) < 2:
        return _redirect("/users", err="Username must be at least 2 letters/numbers (a-z, 0-9, ., _, -).")
    if db.query(StaffUser).filter(StaffUser.username == clean_u).first():
        return _redirect("/users", err=f"Username '{clean_u}' already exists.")
    if len(password) < 6:
        return _redirect("/users", err="Password must be at least 6 characters.")
    if password != confirm_password:
        return _redirect("/users", err="Password and confirmation do not match.")
    eff_role = normalize_role(role, default="viewer")

    created = StaffUser(
        username=clean_u,
        full_name=full_name.strip() or clean_u,
        role=eff_role,
        password_hash=hash_admin_password(password),
        is_active=True,
    )
    db.add(created)
    db.commit()
    db.refresh(created)
    log_audit_event(
        db,
        "USER_CREATED",
        user=current_user,
        request=request,
        status="success",
        details={"target_user_id": created.id, "target_username": created.username, "role": eff_role},
    )
    return _redirect("/users", msg=f"Created {eff_role} account '{clean_u}'.")


@app.post("/users/{user_id}/edit")
def edit_staff_user(
    request: Request,
    user_id: int,
    full_name: str = Form(...),
    role: str = Form(default="technician"),
    is_active: str = Form(default=""),
    new_password: str = Form(default=""),
    current_user: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    user = db.query(StaffUser).filter(StaffUser.id == user_id).first()
    if not user:
        return _redirect("/users", err="Staff user not found.")

    old_role = normalize_role(user.role)
    eff_role = normalize_role(role, default=old_role)
    want_active = is_active == "on"

    # Guard: never allow disabling or demoting the very last active Admin
    if old_role == "admin" and user.is_active and (eff_role != "admin" or not want_active):
        other_admins = (
            db.query(StaffUser)
            .filter(func.lower(StaffUser.role) == "admin", StaffUser.is_active == True, StaffUser.id != user.id)
            .count()
        )
        if other_admins == 0:
            return _redirect("/users", err="Cannot disable or demote the last active Administrator.")

    user.full_name = full_name.strip() or user.username
    user.role = eff_role
    user.is_active = want_active
    if new_password.strip():
        if len(new_password) < 6:
            return _redirect("/users", err="New password must be at least 6 characters.")
        user.password_hash = hash_admin_password(new_password)

    db.commit()
    if old_role != eff_role:
        log_audit_event(
            db,
            "ROLE_CHANGED",
            user=current_user,
            request=request,
            status="success",
            details={
                "target_user_id": user.id,
                "target_username": user.username,
                "old_role": old_role,
                "new_role": eff_role,
            },
        )
    return _redirect("/users", msg=f"Updated IT staff account '{user.username}'.")


@app.post("/users/{user_id}/delete")
def delete_staff_user(
    request: Request,
    user_id: int,
    _user: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    user = db.query(StaffUser).filter(StaffUser.id == user_id).first()
    if not user:
        return _redirect("/users", err="Staff user not found.")
    if getattr(request.state, "user_id", None) == user.id:
        return _redirect("/users", err="You cannot delete the account you are currently signed in with.")
    if normalize_role(user.role) == "admin" and user.is_active:
        other_admins = (
            db.query(StaffUser)
            .filter(func.lower(StaffUser.role) == "admin", StaffUser.is_active == True, StaffUser.id != user.id)
            .count()
        )
        if other_admins == 0:
            return _redirect("/users", err="Cannot delete the last active Administrator.")
    uname = user.username
    db.delete(user)
    db.commit()
    return _redirect("/users", msg=f"Deleted staff user '{uname}'.")


@app.post("/users/toggle-auth")
def toggle_multi_user_auth(
    request: Request,
    enable: str = Form(...),
    _user: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    if enable == "true":
        first_admin = (
            db.query(StaffUser)
            .filter(func.lower(StaffUser.role) == "admin", StaffUser.is_active == True)
            .order_by(StaffUser.id.asc())
            .first()
        )
        if not first_admin:
            return _redirect("/users", err="Create at least one active Admin user before enabling Login Protection.")
        _set_setting(db, "admin_auth_enabled", "true")
        db.commit()
        token = create_session_token(
            username=first_admin.username,
            role=normalize_role(first_admin.role),
            full_name=first_admin.full_name,
            user_id=first_admin.id,
        )
        resp = _redirect("/users", msg=f"Login Protection enabled ({db.query(StaffUser).filter(StaffUser.is_active == True).count()} active IT user(s)).")
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=86400,
            httponly=True,
            samesite="lax",
        )
        return resp

    _set_setting(db, "admin_auth_enabled", "false")
    db.commit()
    resp = _redirect("/users", msg="Login Protection disabled — console is open on LAN.")
    resp.delete_cookie(SESSION_COOKIE_NAME)
    return resp


@app.post("/users/me/password")
def change_own_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    db: Session = Depends(get_db),
):
    uid = getattr(request.state, "user_id", None)
    if not uid:
        return _redirect("/dashboard", err="Not signed in with a staff account.")
    user = db.query(StaffUser).filter(StaffUser.id == int(uid)).first()
    if not user or not verify_admin_password(current_password, user.password_hash):
        return _redirect("/dashboard", err="Current password is incorrect.")
    if len(new_password) < 6:
        return _redirect("/dashboard", err="New password must be at least 6 characters.")
    if new_password != confirm_password:
        return _redirect("/dashboard", err="New password and confirmation do not match.")
    user.password_hash = hash_admin_password(new_password)
    db.commit()
    return _redirect("/dashboard", msg="Your password has been updated.")


@app.post("/settings/notifications")
def save_notification_settings(
    notify_webhook_url: str = Form(default=""),
    notify_telegram_chat_id: str = Form(default=""),
    notify_telegram_token: str = Form(default=""),
    clear_telegram_token: str = Form(default=""),
    notify_smtp_host: str = Form(default=""),
    notify_smtp_port: int = Form(default=587),
    notify_smtp_user: str = Form(default=""),
    notify_smtp_pass: str = Form(default=""),
    clear_smtp_pass: str = Form(default=""),
    notify_smtp_from: str = Form(default=""),
    notify_smtp_to: str = Form(default=""),
    notify_smtp_tls: str = Form(default=""),
    notify_on_offline: str = Form(default=""),
    notify_on_low_disk: str = Form(default=""),
    notify_on_low_toner: str = Form(default=""),
    notify_on_urgent_ticket: str = Form(default=""),
    notify_on_all_tickets: str = Form(default=""),
    telegram_bot_enabled: str = Form(default=""),
    telegram_allow_public_tickets: str = Form(default=""),
    db: Session = Depends(get_db),
):
    _set_setting(db, "notify_webhook_url", notify_webhook_url.strip())
    _set_setting(db, "notify_telegram_chat_id", notify_telegram_chat_id.strip())
    if clear_telegram_token == "on":
        _set_setting(db, "notify_telegram_token_enc", "")
    elif notify_telegram_token.strip():
        _set_setting(db, "notify_telegram_token_enc", encrypt_secret(notify_telegram_token.strip()))

    _set_setting(db, "notify_smtp_host", notify_smtp_host.strip())
    _set_setting(db, "notify_smtp_port", str(notify_smtp_port or 587))
    _set_setting(db, "notify_smtp_user", notify_smtp_user.strip())
    if clear_smtp_pass == "on":
        _set_setting(db, "notify_smtp_pass_enc", "")
    elif notify_smtp_pass.strip():
        _set_setting(db, "notify_smtp_pass_enc", encrypt_secret(notify_smtp_pass.strip()))
    _set_setting(db, "notify_smtp_from", notify_smtp_from.strip())
    _set_setting(db, "notify_smtp_to", notify_smtp_to.strip())
    _set_setting(db, "notify_smtp_tls", "true" if notify_smtp_tls == "on" else "false")

    _set_setting(db, "notify_on_offline", "true" if notify_on_offline == "on" else "false")
    _set_setting(db, "notify_on_low_disk", "true" if notify_on_low_disk == "on" else "false")
    _set_setting(db, "notify_on_low_toner", "true" if notify_on_low_toner == "on" else "false")
    _set_setting(db, "notify_on_urgent_ticket", "true" if notify_on_urgent_ticket == "on" else "false")
    _set_setting(db, "notify_on_all_tickets", "true" if notify_on_all_tickets == "on" else "false")
    _set_setting(db, "telegram_bot_enabled", "true" if telegram_bot_enabled == "on" else "false")
    _set_setting(db, "telegram_allow_public_tickets", "true" if telegram_allow_public_tickets == "on" else "false")
    db.commit()
    return _redirect("/settings", msg="External push notification & two-way Telegram bot settings saved.")


@app.post("/settings/notifications/test")
async def test_notifications_route(db: Session = Depends(get_db)):
    settings = _get_settings(db)
    if not has_any_channel_configured(settings):
        return _redirect("/settings", err="Configure at least one channel (Webhook, Telegram, or SMTP Email) before testing.")

    lan_ip = _get_server_lan_ip()
    results = await asyncio.to_thread(
        dispatch_alert_sync,
        settings,
        "Test Notification",
        f"This is a live test alert from NetTrack Ops running on {lan_ip}:8008.",
        "ok",
        None,
        True,
    )
    ok_list = [f"{ch} ({detail})" for ch, ok, detail in results if ok]
    err_list = [f"{ch}: {detail}" for ch, ok, detail in results if not ok]
    if err_list and not ok_list:
        return _redirect("/settings", err=f"Notification test failed — {'; '.join(err_list)}")
    if err_list:
        return _redirect("/settings", msg=f"Sent via {', '.join(ok_list)}; failed: {'; '.join(err_list)}")
    return _redirect("/settings", msg=f"Test notification delivered via {', '.join(ok_list)}!")


@app.post("/settings/backups/config")
def save_backup_config(
    auto_backup_enabled: str = Form(default=""),
    backup_retention_count: int = Form(default=7),
    backup_secondary_dir: str = Form(default=""),
    db: Session = Depends(get_db),
):
    _set_setting(db, "auto_backup_enabled", "true" if auto_backup_enabled == "on" else "false")
    _set_setting(db, "backup_retention_count", str(max(1, min(backup_retention_count or 7, 90))))
    _set_setting(db, "backup_secondary_dir", backup_secondary_dir.strip())
    db.commit()
    return _redirect("/settings", msg="Automated backup policy saved.")


@app.post("/settings/backups/create")
async def create_backup_now(db: Session = Depends(get_db)):
    settings = _get_settings(db)
    retention = int(settings.get("backup_retention_count", "7") or "7")
    secondary = settings.get("backup_secondary_dir", "").strip() or None
    try:
        info = await asyncio.to_thread(
            create_backup,
            retention_count=retention,
            secondary_dir=secondary,
            include_vault_key=True,
        )
    except Exception as exc:
        return _redirect("/settings", err=f"Backup failed: {exc}")

    msg = f"Created backup {info['filename']} ({info['size_kb']} KB)."
    if info.get("copied_secondary"):
        msg += f" Also copied to secondary folder."
    elif info.get("secondary_error"):
        msg += f" Secondary copy warning: {info['secondary_error']}"
    return _redirect("/settings", msg=msg)


@app.get("/settings/backups/{filename}")
def download_backup_file(filename: str):
    target = resolve_backup_file(filename)
    if not target:
        raise HTTPException(status_code=404, detail="Backup file not found")
    return FileResponse(
        target,
        media_type="application/zip",
        filename=target.name,
    )


@app.post("/settings/backups/{filename}/delete")
def delete_backup_file_route(filename: str):
    if delete_backup(filename):
        return _redirect("/settings", msg=f"Deleted backup archive {filename}.")
    return _redirect("/settings", err="Backup archive not found.")


# ---------------------------------------------------------------------------
# Built-in IT Knowledge Base (GLPI-style Runbooks)
# ---------------------------------------------------------------------------
@app.get("/kb", response_class=HTMLResponse)
def kb_page(
    request: Request,
    category: str = Query(default="All"),
    q: str = Query(default=""),
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    query = db.query(KBArticle)
    if category != "All":
        query = query.filter(KBArticle.category == category)
    if q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                KBArticle.title.ilike(like),
                KBArticle.symptoms.ilike(like),
                KBArticle.solution.ilike(like),
            )
        )
    articles = query.order_by(KBArticle.updated_at.desc()).all()
    return templates.TemplateResponse(
        request,
        "kb.html",
        {
            **_nav_context(db, request),
            "active_page": "kb",
            "articles": articles,
            "categories": TICKET_CATEGORIES,
            "selected_category": category,
            "q": q,
            "msg": msg,
            "err": err,
        },
    )


@app.post("/kb")
def create_kb_article(
    title: str = Form(...),
    category: str = Form(default="Other"),
    symptoms: str = Form(default=""),
    solution: str = Form(...),
    db: Session = Depends(get_db),
):
    if not title.strip() or not solution.strip():
        return _redirect("/kb", err="Title and solution steps are required.")
    db.add(
        KBArticle(
            title=title.strip(),
            category=category,
            symptoms=symptoms.strip() or None,
            solution=solution.strip(),
        )
    )
    db.commit()
    return _redirect("/kb", msg=f"Saved Knowledge Base article '{title.strip()}'.")


@app.post("/kb/{article_id}/delete")
def delete_kb_article(article_id: int, db: Session = Depends(get_db)):
    art = db.query(KBArticle).filter(KBArticle.id == article_id).first()
    if not art:
        return _redirect("/kb", err="Article not found.")
    title = art.title
    db.delete(art)
    db.commit()
    return _redirect("/kb", msg=f"Deleted KB article '{title}'.")


# ---------------------------------------------------------------------------
# Manager Ticket Dispatch, IT Team Workload & Slide-Over Ticket Drawer
# ---------------------------------------------------------------------------
def _notify_ticket_assignment(db: Session, ticket: Ticket, member: TeamMember, actor: str) -> None:
    """Optionally ping the assigned technician (or IT group) on Telegram without blocking requests."""
    try:
        s = _get_settings(db)
        tg_token = decrypt_secret(s.get("notify_telegram_token_enc")) or ""
        target_chat = (member.telegram_chat_id or "").strip() or (s.get("notify_telegram_chat_id") or "").strip()
        if not tg_token or not target_chat:
            return
        lan_ip = _get_server_lan_ip()
        msg_lines = [
            f"Assigned To: {member.full_name} ({member.role_specialty})",
            f"Dispatched By: {actor}",
            f"Priority: {ticket.priority} | Status: {ticket.status}",
            f"Requester: {ticket.requester or 'IT'} ({ticket.department or 'General'})",
            f"Device: {ticket.device_name or 'General'} ({ticket.ip_address or 'N/A'})",
            f"Issue: {ticket.title}",
        ]
        if ticket.manager_instructions:
            msg_lines.append(f"Manager Note: {ticket.manager_instructions}")
        msg_lines.append(f"Open: http://{lan_ip}:8008/tickets")
        import threading
        threading.Thread(
            target=send_telegram,
            args=(tg_token, target_chat, f"Ticket Dispatched: {ticket.ticket_code}", "\n".join(msg_lines), "info"),
            daemon=True,
        ).start()
    except Exception:
        pass


def _build_team_workload(db: Session) -> dict:
    all_members = db.query(TeamMember).order_by(TeamMember.is_active.desc(), TeamMember.full_name.asc()).all()
    active_members = [m for m in all_members if m.is_active]
    active_tickets = (
        db.query(Ticket)
        .filter(Ticket.status.in_(["Open", "Assigned", "In Progress"]))
        .all()
    )
    counts_by_member: Dict[int, Dict[str, int]] = {}
    unassigned_count = 0
    for t in active_tickets:
        if t.assigned_to_id is None:
            unassigned_count += 1
        else:
            b = counts_by_member.setdefault(
                t.assigned_to_id, {"active": 0, "open": 0, "in_progress": 0, "urgent": 0}
            )
            b["active"] += 1
            if t.status == "In Progress":
                b["in_progress"] += 1
            else:
                b["open"] += 1
            if t.priority in ("Critical", "Urgent", "High"):
                b["urgent"] += 1

    workload_cards = []
    for m in active_members:
        c = counts_by_member.get(m.id, {"active": 0, "open": 0, "in_progress": 0, "urgent": 0})
        workload_cards.append(
            {
                "member": m,
                "active_count": c["active"],
                "open_count": c["open"],
                "in_progress_count": c["in_progress"],
                "urgent_count": c["urgent"],
            }
        )
    return {
        "all_members": all_members,
        "active_members": active_members,
        "workload_cards": workload_cards,
        "unassigned_count": unassigned_count,
    }


def _filter_tickets_query(
    db: Session,
    tab: str,
    category: str,
    q: str,
    assigned_to: str = "All",
    department: str = "All",
    viewer_names: Optional[List[str]] = None,
):
    query = db.query(Ticket).options(
        joinedload(Ticket.device).joinedload(Device.vlan),
        joinedload(Ticket.ip_phone),
        joinedload(Ticket.assigned_member),
    )
    if viewer_names:
        lowered = [n.strip().lower() for n in viewer_names if n and n.strip()]
        if lowered:
            query = query.filter(func.lower(Ticket.requester).in_(lowered))
        else:
            query = query.filter(Ticket.id == -1)
    if tab == "unassigned":
        query = query.filter(Ticket.assigned_to_id.is_(None), Ticket.status != "Resolved")
    elif tab == "open":
        query = query.filter(Ticket.status == "Open")
    elif tab in ("in_progress", "assigned_in_progress"):
        query = query.filter(Ticket.status.in_(["Assigned", "In Progress"]))
    elif tab in ("critical_high", "high_urgent"):
        query = query.filter(Ticket.priority.in_(["Critical", "Urgent", "High"]), Ticket.status != "Resolved")
    elif tab == "resolved":
        query = query.filter(Ticket.status == "Resolved")

    if category != "All":
        query = query.filter(Ticket.category == category)
    if department and department != "All":
        query = query.filter(Ticket.department == department)
    if assigned_to and assigned_to != "All":
        if assigned_to == "unassigned":
            query = query.filter(Ticket.assigned_to_id.is_(None))
        elif assigned_to.isdigit():
            query = query.filter(Ticket.assigned_to_id == int(assigned_to))

    if q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Ticket.ticket_code.ilike(like),
                Ticket.title.ilike(like),
                Ticket.description.ilike(like),
                Ticket.device_name.ilike(like),
                Ticket.ip_address.ilike(like),
                Ticket.requester.ilike(like),
                Ticket.department.ilike(like),
                Ticket.hardware_specs.ilike(like),
                Ticket.technician_notes.ilike(like),
                Ticket.manager_instructions.ilike(like),
            )
        )
    return query.order_by(Ticket.created_at.desc())


@app.post("/team")
def create_team_member(
    full_name: str = Form(...),
    role_specialty: str = Form(default=""),
    role: str = Form(default=""),
    email_or_ext: str = Form(default=""),
    email: str = Form(default=""),
    telegram_chat_id: str = Form(default=""),
    _user: dict = Depends(require_roles("admin", "manager")),
    db: Session = Depends(get_db),
):
    clean_name = full_name.strip()
    if not clean_name:
        return _redirect("/tickets", err="Technician full name is required.")
    resolved_role = (role_specialty or role).strip() or "Desktop Support"
    resolved_email = (email_or_ext or email).strip() or None
    db.add(
        TeamMember(
            full_name=clean_name,
            role_specialty=resolved_role,
            email_or_ext=resolved_email,
            telegram_chat_id=telegram_chat_id.strip() or None,
            is_active=True,
        )
    )
    db.commit()
    return _redirect("/tickets", msg=f"Added IT team member '{clean_name}'.")


@app.post("/team/{member_id}/edit")
def edit_team_member(
    member_id: int,
    full_name: str = Form(...),
    role_specialty: str = Form(default=""),
    role: str = Form(default=""),
    email_or_ext: str = Form(default=""),
    email: str = Form(default=""),
    telegram_chat_id: str = Form(default=""),
    is_active: str = Form(default=""),
    _user: dict = Depends(require_roles("admin", "manager")),
    db: Session = Depends(get_db),
):
    m = db.query(TeamMember).filter(TeamMember.id == member_id).first()
    if not m:
        return _redirect("/tickets", err="Team member not found.")
    m.full_name = full_name.strip() or m.full_name
    m.role_specialty = (role_specialty or role).strip() or m.role_specialty
    m.email_or_ext = (email_or_ext or email).strip() or None
    m.telegram_chat_id = telegram_chat_id.strip() or None
    m.is_active = is_active == "on"
    db.commit()
    return _redirect("/tickets", msg=f"Updated IT team member '{m.full_name}'.")


@app.post("/team/{member_id}/toggle")
def toggle_team_member(
    member_id: int,
    _user: dict = Depends(require_roles("admin", "manager")),
    db: Session = Depends(get_db),
):
    m = db.query(TeamMember).filter(TeamMember.id == member_id).first()
    if not m:
        return _redirect("/tickets", err="Team member not found.")
    m.is_active = not m.is_active
    db.commit()
    state = "activated" if m.is_active else "deactivated"
    return _redirect("/tickets", msg=f"Team member '{m.full_name}' {state}.")


@app.post("/team/{member_id}/delete")
def delete_team_member(
    member_id: int,
    _user: dict = Depends(require_roles("admin", "manager")),
    db: Session = Depends(get_db),
):
    m = db.query(TeamMember).filter(TeamMember.id == member_id).first()
    if not m:
        return _redirect("/tickets", err="Team member not found.")
    name = m.full_name
    db.delete(m)
    db.commit()
    return _redirect("/tickets", msg=f"Removed IT team member '{name}'.")


@app.get("/tickets/workload", response_class=HTMLResponse)
def tickets_workload_partial(
    request: Request,
    tab: str = Query(default="all"),
    assigned_to: str = Query(default="All"),
    category: str = Query(default="All"),
    department: str = Query(default="All"),
    q: str = Query(default=""),
    db: Session = Depends(get_db),
):
    if tab == "high_urgent":
        tab = "critical_high"
    wl = _build_team_workload(db)
    all_tickets = db.query(Ticket).all()
    tab_counts = {
        "all": len(all_tickets),
        "unassigned": sum(1 for t in all_tickets if t.assigned_to_id is None and t.status != "Resolved"),
        "open": sum(1 for t in all_tickets if t.status == "Open"),
        "in_progress": sum(1 for t in all_tickets if t.status in ("Assigned", "In Progress")),
        "critical_high": sum(1 for t in all_tickets if t.priority in ("Critical", "Urgent", "High") and t.status != "Resolved"),
        "resolved": sum(1 for t in all_tickets if t.status == "Resolved"),
    }
    return templates.TemplateResponse(
        request,
        "partials/ticket_workload.html",
        {
            "workload_cards": wl["workload_cards"],
            "unassigned_count": wl["unassigned_count"],
            "tab_counts": tab_counts,
            "is_htmx": bool(request.headers.get("HX-Request")),
            "tab": tab,
            "selected_assigned_to": assigned_to,
            "selected_category": category,
            "selected_department": department,
            "q": q,
        },
    )


@app.get("/tickets/queue", response_class=HTMLResponse)
def tickets_queue_partial(
    request: Request,
    tab: str = Query(default="all"),
    category: str = Query(default="All"),
    assigned_to: str = Query(default="All"),
    department: str = Query(default="All"),
    q: str = Query(default=""),
    db: Session = Depends(get_db),
):
    viewer_names = (
        [getattr(request.state, "admin_user", None), getattr(request.state, "user_full_name", None)]
        if getattr(request.state, "user_role", "admin") == "viewer"
        else None
    )
    tickets = _filter_tickets_query(
        db,
        tab,
        category,
        q,
        assigned_to=assigned_to,
        department=department,
        viewer_names=viewer_names,
    ).all()
    wl = _build_team_workload(db)
    return templates.TemplateResponse(
        request,
        "partials/ticket_queue.html",
        {
            "tickets": tickets,
            "statuses": TICKET_STATUSES,
            "active_members": wl["active_members"],
            "active_viewers_map": _all_active_ticket_viewers_map(),
            "tab": tab,
            "selected_category": category,
            "selected_assigned_to": assigned_to,
            "selected_department": department,
            "q": q,
        },
    )


@app.get("/tickets", response_class=HTMLResponse)
def tickets_page(
    request: Request,
    tab: str = Query(default="all"),
    status: Optional[str] = Query(default=None),
    category: str = Query(default="All"),
    assigned_to: str = Query(default="All"),
    department: str = Query(default="All"),
    q: str = Query(default=""),
    raise_for_device: Optional[int] = Query(default=None),
    raise_for_phone: Optional[int] = Query(default=None),
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    # Normalize tab aliases and legacy ?status=... links cleanly
    if tab == "high_urgent":
        tab = "critical_high"
    elif status == "Open" and tab == "all":
        tab = "open"
    elif status == "In Progress" and tab == "all":
        tab = "in_progress"
    elif status == "Resolved" and tab == "all":
        tab = "resolved"

    viewer_names = (
        [getattr(request.state, "admin_user", None), getattr(request.state, "user_full_name", None)]
        if getattr(request.state, "user_role", "admin") == "viewer"
        else None
    )
    if viewer_names:
        lowered = [n.strip().lower() for n in viewer_names if n and n.strip()]
        all_tickets = (
            db.query(Ticket).filter(func.lower(Ticket.requester).in_(lowered)).all()
            if lowered
            else []
        )
    else:
        all_tickets = db.query(Ticket).all()
    tab_counts = {
        "all": len(all_tickets),
        "unassigned": sum(1 for t in all_tickets if t.assigned_to_id is None and t.status != "Resolved"),
        "open": sum(1 for t in all_tickets if t.status == "Open"),
        "in_progress": sum(1 for t in all_tickets if t.status in ("Assigned", "In Progress")),
        "critical_high": sum(1 for t in all_tickets if t.priority in ("Critical", "Urgent", "High") and t.status != "Resolved"),
        "resolved": sum(1 for t in all_tickets if t.status == "Resolved"),
    }

    tickets = _filter_tickets_query(
        db,
        tab,
        category,
        q,
        assigned_to=assigned_to,
        department=department,
        viewer_names=viewer_names,
    ).all()
    wl = _build_team_workload(db)
    # Build distinct department list combining standard + any custom departments on existing tickets
    dept_set = list(CLIENT_DEPARTMENTS)
    for t in all_tickets:
        if t.department and t.department not in dept_set:
            dept_set.append(t.department)

    devices = (
        db.query(Device)
        .options(joinedload(Device.vlan))
        .order_by(Device.hostname.asc())
        .all()
    )
    prefill_device = (
        db.query(Device)
        .options(joinedload(Device.vlan))
        .filter(Device.id == raise_for_device)
        .first()
        if raise_for_device
        else None
    )
    ip_phones_list = db.query(IpPhone).order_by(IpPhone.extension.asc(), IpPhone.id.asc()).all()
    prefill_phone = (
        db.query(IpPhone).filter(IpPhone.id == raise_for_phone).first()
        if raise_for_phone
        else None
    )

    return templates.TemplateResponse(
        request,
        "tickets.html",
        {
            **_nav_context(db, request),
            "active_page": "tickets",
            "tickets": tickets,
            "devices": devices,
            "ip_phones": ip_phones_list,
            "tab": tab,
            "tab_counts": tab_counts,
            "workload_cards": wl["workload_cards"],
            "unassigned_count": wl["unassigned_count"],
            "active_members": wl["active_members"],
            "all_members": wl["all_members"],
            "active_viewers_map": _all_active_ticket_viewers_map(),
            "specialties": TEAM_SPECIALTIES,
            "categories": TICKET_CATEGORIES,
            "priorities": TICKET_PRIORITIES,
            "statuses": TICKET_STATUSES,
            "sources": TICKET_SOURCES,
            "departments": dept_set,
            "selected_category": category,
            "selected_assigned_to": assigned_to,
            "selected_department": department,
            "q": q,
            "prefill_device": prefill_device,
            "prefill_phone": prefill_phone,
            "msg": msg,
            "err": err,
        },
    )


@app.get("/tickets/export")
def export_tickets_excel(
    tab: str = Query(default="all"),
    category: str = Query(default="All"),
    assigned_to: str = Query(default="All"),
    department: str = Query(default="All"),
    q: str = Query(default=""),
    db: Session = Depends(get_db),
):
    tickets = _filter_tickets_query(db, tab, category, q, assigned_to=assigned_to, department=department).all()
    xlsx_bytes = build_tickets_workbook(tickets=tickets, sheet_title="Received Tickets")
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="NetTrack_Support_Tickets.xlsx"'},
    )


@app.get("/tickets/{ticket_id}/drawer", response_class=HTMLResponse)
def ticket_drawer(
    request: Request,
    ticket_id: int,
    viewer_id: str = Query(default=""),
    db: Session = Depends(get_db),
):
    ticket = (
        db.query(Ticket)
        .options(
            joinedload(Ticket.device).joinedload(Device.vlan),
            joinedload(Ticket.ip_phone),
            joinedload(Ticket.assigned_member),
        )
        .filter(Ticket.id == ticket_id)
        .first()
    )
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")
    actor_name = _current_actor(request)
    other_viewers = (
        _touch_ticket_viewer(ticket_id, viewer_id, actor_name)
        if viewer_id
        else _other_ticket_viewers(ticket_id, current_name=actor_name)
    )
    wl = _build_team_workload(db)
    return templates.TemplateResponse(
        request,
        "partials/ticket_drawer.html",
        {
            "ticket": ticket,
            "statuses": TICKET_STATUSES,
            "priorities": TICKET_PRIORITIES,
            "categories": TICKET_CATEGORIES,
            "active_members": wl["active_members"],
            "resolution_templates": RESOLUTION_TEMPLATES,
            "other_viewers": other_viewers,
            "is_windows_host": sys.platform.startswith("win"),
            "remote_online_ids": remote_hub.online_device_ids(),
        "relay_online_ips": relay.online_ips() | remote_hub.online_ips(),
            "current_user_role": normalize_role(getattr(request.state, "user_role", "admin"), default="admin"),
            "remediation_playbooks": list_playbooks(),
        },
    )


@app.post("/tickets/{ticket_id}/heartbeat", response_class=HTMLResponse)
def ticket_viewer_heartbeat(
    request: Request,
    ticket_id: int,
    viewer_id: str = Form(default=""),
    viewer_name: str = Form(default=""),
):
    """Zammad-style active viewer presence heartbeat for ticket collision detection."""
    actor = viewer_name.strip() or _current_actor(request)
    other_viewers = _touch_ticket_viewer(ticket_id, viewer_id or f"anon-{id(request)}", actor)
    return templates.TemplateResponse(
        request,
        "partials/ticket_viewers.html",
        {"other_viewers": other_viewers, "ticket_id": ticket_id},
    )


@app.get("/tickets/{ticket_id}/viewers", response_class=HTMLResponse)
def ticket_viewers_partial(
    request: Request,
    ticket_id: int,
    viewer_id: str = Query(default=""),
):
    actor = _current_actor(request)
    other_viewers = _other_ticket_viewers(ticket_id, exclude_viewer_id=viewer_id, current_name=actor)
    return templates.TemplateResponse(
        request,
        "partials/ticket_viewers.html",
        {"other_viewers": other_viewers, "ticket_id": ticket_id},
    )


@app.post("/tickets/{ticket_id}/leave")
def ticket_viewer_leave(
    ticket_id: int,
    viewer_id: str = Form(default=""),
):
    _remove_ticket_viewer(ticket_id, viewer_id)
    return Response(status_code=204)


@app.post("/tickets/{ticket_id}/assign")
def assign_ticket_inline(
    request: Request,
    ticket_id: int,
    assigned_to_id: str = Form(default=""),
    auto_status: str = Form(default="1"),
    _user: dict = Depends(require_roles("admin", "manager")),
    db: Session = Depends(get_db),
):
    """One-click inline Manager assignment via HTMX without page reload."""
    ticket = (
        db.query(Ticket)
        .options(joinedload(Ticket.assigned_member))
        .filter(Ticket.id == ticket_id)
        .first()
    )
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    actor = _current_actor(request)
    if actor == "Local Admin":
        actor = "IT Manager"
    now = _utcnow()
    clean_id = assigned_to_id.strip()

    if not clean_id or clean_id == "0":
        old_name = ticket.assigned_name
        ticket.assigned_to_id = None
        ticket.assigned_at = None
        ticket.updated_at = now
        if old_name:
            ticket.append_activity(f"Unassigned from {old_name} by {actor}.", actor=actor)
        db.commit()
        resp = Response(status_code=200, content="")
        resp.headers["HX-Trigger"] = json.dumps(
            {
                "toast": {"message": f"{ticket.ticket_code} moved back to Unassigned.", "type": "info"},
                "refreshWorkload": True,
                "refreshQueue": True,
            }
        )
        return resp

    member = db.query(TeamMember).filter(TeamMember.id == int(clean_id)).first()
    if not member:
        raise HTTPException(status_code=404, detail="Team member not found")

    old_name = ticket.assigned_name
    ticket.assigned_to_id = member.id
    ticket.assigned_at = now
    ticket.updated_at = now
    if auto_status.lower() in ("1", "true", "on", "yes") and ticket.status == "Open":
        ticket.status = "Assigned"
    if old_name and old_name != member.full_name:
        ticket.append_activity(
            f"Assigned to {member.full_name} by {actor} (reassigned from {old_name}).",
            actor=actor,
        )
    else:
        ticket.append_activity(f"Assigned to {member.full_name} by {actor}.", actor=actor)
    db.commit()
    db.refresh(ticket)
    _notify_ticket_assignment(db, ticket, member, actor)

    resp = Response(status_code=200, content="")
    resp.headers["HX-Trigger"] = json.dumps(
        {
            "toast": {"message": f"{ticket.ticket_code} assigned to {member.full_name} ({ticket.status}).", "type": "success"},
            "refreshWorkload": True,
            "refreshQueue": True,
        }
    )
    return resp


@app.post("/tickets/bulk-assign")
def bulk_assign_tickets(
    request: Request,
    ticket_ids: str = Form(default=""),
    assigned_to_id: str = Form(...),
    auto_status: str = Form(default="on"),
    manager_instructions: str = Form(default=""),
    _user: dict = Depends(require_roles("admin", "manager")),
    db: Session = Depends(get_db),
):
    """Bulk-dispatch multiple incoming tickets to a chosen IT technician at once."""
    parsed_ids = [int(x.strip()) for x in ticket_ids.split(",") if x.strip().isdigit()]
    if not parsed_ids:
        if request.headers.get("HX-Request"):
            r = Response(status_code=200, content="")
            r.headers["HX-Trigger"] = json.dumps(
                {"toast": {"message": "Select at least one ticket to bulk assign.", "type": "error"}}
            )
            return r
        return _redirect("/tickets", err="Select at least one ticket to bulk assign.")

    actor = _current_actor(request)
    if actor == "Local Admin":
        actor = "IT Manager"
    now = _utcnow()
    clean_mid = assigned_to_id.strip()
    member = db.query(TeamMember).filter(TeamMember.id == int(clean_mid)).first() if clean_mid.isdigit() else None
    if clean_mid and clean_mid != "0" and member is None:
        if request.headers.get("HX-Request"):
            r = Response(status_code=200, content="")
            r.headers["HX-Trigger"] = json.dumps(
                {"toast": {"message": "Selected technician not found.", "type": "error"}}
            )
            return r
        return _redirect("/tickets", err="Selected technician not found.")

    tickets = db.query(Ticket).filter(Ticket.id.in_(parsed_ids)).all()
    for t in tickets:
        if member:
            t.assigned_to_id = member.id
            t.assigned_at = now
            if auto_status.lower() in ("1", "true", "on", "yes") and t.status == "Open":
                t.status = "Assigned"
            if manager_instructions.strip():
                t.manager_instructions = manager_instructions.strip()
            t.append_activity(
                f"Assigned to {member.full_name} by {actor}"
                + (f" — Note: {manager_instructions.strip()}" if manager_instructions.strip() else "."),
                actor=actor,
            )
            _notify_ticket_assignment(db, t, member, actor)
        else:
            t.assigned_to_id = None
            t.assigned_at = None
            t.append_activity(f"Bulk unassigned by {actor}.", actor=actor)
        t.updated_at = now

    db.commit()
    summary_msg = (
        f"Assigned {len(tickets)} ticket(s) to {member.full_name}."
        if member
        else f"Unassigned {len(tickets)} ticket(s)."
    )
    if request.headers.get("HX-Request"):
        resp = Response(status_code=200, content="")
        resp.headers["HX-Trigger"] = json.dumps(
            {
                "toast": {"message": summary_msg, "type": "success" if member else "info"},
                "refreshWorkload": True,
                "refreshQueue": True,
            }
        )
        return resp
    return _redirect("/tickets", msg=summary_msg)


@app.post("/tickets")
def create_ticket(
    background_tasks: BackgroundTasks,
    title: str = Form(...),
    description: str = Form(default=""),
    requester: str = Form(default="IT Admin"),
    department: str = Form(default="IT"),
    source: str = Form(default="Admin Console"),
    category: str = Form(default="Other"),
    priority: str = Form(default="Medium"),
    device_id: Optional[str] = Form(default=""),
    ip_phone_id: Optional[str] = Form(default=""),
    device_name: str = Form(default=""),
    ip_address: str = Form(default=""),
    vlan_label: str = Form(default=""),
    hardware_specs: str = Form(default=""),
    technician_notes: str = Form(default=""),
    assigned_to_id: Optional[str] = Form(default=""),
    manager_instructions: str = Form(default=""),
    db: Session = Depends(get_db),
):
    parsed_device_id = int(device_id) if device_id and device_id.isdigit() else None
    parsed_phone_id = int(ip_phone_id) if ip_phone_id and ip_phone_id.isdigit() else None
    dev = (
        db.query(Device)
        .options(joinedload(Device.vlan))
        .filter(Device.id == parsed_device_id)
        .first()
        if parsed_device_id
        else None
    )
    phone = (
        db.query(IpPhone).filter(IpPhone.id == parsed_phone_id).first()
        if parsed_phone_id
        else None
    )

    if dev:
        resolved_name = dev.hostname
        resolved_ip = dev.ip_address
        resolved_vlan = (
            f"VLAN {dev.vlan.vlan_id} - {dev.vlan.name}" if dev.vlan else vlan_label.strip() or None
        )
        resolved_specs = hardware_specs.strip() or dev.hardware_summary or None
    elif phone:
        resolved_name = device_name.strip() or f"Ext {phone.extension} — {phone.display_name}"
        resolved_ip = ip_address.strip() or phone.ip_address
        resolved_vlan = vlan_label.strip() or (f"Voice VLAN {phone.voice_vlan}" if phone.voice_vlan else None)
        resolved_specs = hardware_specs.strip() or phone.summary_line or None
    else:
        resolved_name = device_name.strip() or None
        resolved_ip = ip_address.strip() or None
        resolved_vlan = vlan_label.strip() or None
        resolved_specs = hardware_specs.strip() or None

    assigned_member = (
        db.query(TeamMember).filter(TeamMember.id == int(assigned_to_id)).first()
        if (assigned_to_id and assigned_to_id.isdigit())
        else None
    )
    now_ts = _utcnow()
    ticket = Ticket(
        ticket_code=_next_ticket_code(db),
        device_id=dev.id if dev else None,
        ip_phone_id=phone.id if phone else None,
        device_name=resolved_name,
        ip_address=resolved_ip,
        vlan_label=resolved_vlan,
        hardware_specs=resolved_specs,
        title=title.strip(),
        description=description.strip() or None,
        requester=requester.strip() or "IT Admin",
        department=department.strip() or "IT",
        source=source.strip() or "Admin Console",
        category=category,
        priority=priority,
        status="Assigned" if assigned_member else "Open",
        assigned_to_id=assigned_member.id if assigned_member else None,
        assigned_at=now_ts if assigned_member else None,
        manager_instructions=manager_instructions.strip() or None,
        technician_notes=technician_notes.strip() or None,
    )
    ticket.append_activity(
        f"Ticket created via {ticket.source} ({ticket.priority} priority)"
        + (f" for {resolved_name} ({resolved_ip})" if resolved_name else "")
        + (f" — assigned to {assigned_member.full_name}" if assigned_member else ""),
        actor=ticket.requester or "Local Admin",
    )
    db.add(ticket)
    db.commit()
    db.refresh(ticket)
    if ticket.device_id:
        background_tasks.add_task(request_agent_snapshot, ticket.id, ticket.device_id)
    try:
        s = _get_settings(db)
        should_notify = (
            s.get("notify_on_all_tickets") == "true"
            or (ticket.priority in ("Urgent", "Critical") and s.get("notify_on_urgent_ticket") == "true")
        )
        if should_notify:
            sev = "critical" if ticket.priority in ("Urgent", "Critical") else ("warning" if ticket.priority == "High" else "info")
            lan_ip = _get_server_lan_ip()
            fire_alert_background(
                settings=s,
                title=f"New {ticket.priority} Ticket: {ticket.ticket_code}",
                message=(
                    f"From: {ticket.requester} ({ticket.department})\n"
                    f"Device: {ticket.device_name or 'General'} ({ticket.ip_address or 'N/A'})\n"
                    f"Category: {ticket.category}\n"
                    f"Issue: {ticket.title}\n"
                    f"Open: http://{lan_ip}:8008/tickets"
                ),
                severity=sev,
                alert_key=f"ticket:{ticket.id}",
            )
    except Exception:
        pass
    return _redirect("/tickets", msg=f"Ticket {ticket.ticket_code} created.")


@app.post("/tickets/{ticket_id}/status")
def inline_update_ticket_status(
    request: Request,
    ticket_id: int,
    status: str = Form(...),
    db: Session = Depends(get_db),
):
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")
    old_status = ticket.status
    ticket.status = status
    ticket.updated_at = _utcnow()
    if old_status != status:
        ticket.append_activity(f"Status changed from '{old_status}' to '{status}'.", actor=_current_actor(request))
    db.commit()
    resp = HTMLResponse("")
    resp.headers["HX-Trigger"] = json.dumps(
        {
            "toast": {"message": f"{ticket.ticket_code} moved to {status}.", "type": "success"},
            "refreshWorkload": True,
            "refreshQueue": True,
        }
    )
    return resp


@app.post("/tickets/{ticket_id}/update")
def update_ticket(
    request: Request,
    ticket_id: int,
    status: str = Form(...),
    priority: str = Form(...),
    category: str = Form(...),
    assigned_to_id: str = Form(default=""),
    manager_instructions: str = Form(default=""),
    technician_notes: str = Form(default=""),
    activity_note: str = Form(default=""),
    db: Session = Depends(get_db),
):
    ticket = (
        db.query(Ticket)
        .options(
            joinedload(Ticket.device).joinedload(Device.vlan),
            joinedload(Ticket.ip_phone),
            joinedload(Ticket.assigned_member),
        )
        .filter(Ticket.id == ticket_id)
        .first()
    )
    if not ticket:
        if request.headers.get("HX-Request"):
            raise HTTPException(status_code=404, detail="Ticket not found")
        return _redirect("/tickets", err="Ticket not found.")

    actor_name = _current_actor(request)
    changes = []
    if ticket.status != status:
        changes.append(f"Status: {ticket.status} → {status}")
    if ticket.priority != priority:
        changes.append(f"Priority: {ticket.priority} → {priority}")
    if ticket.category != category:
        changes.append(f"Category: {ticket.category} → {category}")

    # Handle manager assignment / reassignment inside drawer
    new_member = None
    clean_aid = assigned_to_id.strip()
    new_aid = int(clean_aid) if clean_aid.isdigit() and int(clean_aid) > 0 else None
    if new_aid != ticket.assigned_to_id:
        if new_aid:
            new_member = db.query(TeamMember).filter(TeamMember.id == new_aid).first()
            if new_member:
                ticket.assigned_to_id = new_member.id
                ticket.assigned_member = new_member
                ticket.assigned_at = _utcnow()
                if ticket.status == "Open" and status == "Open":
                    status = "Assigned"
                changes.append(f"Assigned to {new_member.full_name} by {actor_name}")
        else:
            old_assignee = ticket.assigned_name
            ticket.assigned_to_id = None
            ticket.assigned_member = None
            ticket.assigned_at = None
            if old_assignee:
                changes.append(f"Unassigned from {old_assignee}")

    new_mgr_note = manager_instructions.strip() or None
    if new_mgr_note != ticket.manager_instructions and new_mgr_note:
        changes.append(f"Manager note: {new_mgr_note}")

    ticket.status = status
    ticket.priority = priority
    ticket.category = category
    ticket.manager_instructions = new_mgr_note
    ticket.technician_notes = technician_notes.strip() or None
    ticket.updated_at = _utcnow()

    if activity_note.strip():
        ticket.append_activity(activity_note.strip(), actor=actor_name)
    elif changes:
        ticket.append_activity("; ".join(changes), actor=actor_name)
    else:
        ticket.append_activity("Updated technician notes.", actor=actor_name)

    db.commit()
    db.refresh(ticket)
    if new_member is not None:
        _notify_ticket_assignment(db, ticket, new_member, actor_name)

    if request.headers.get("HX-Request"):
        wl = _build_team_workload(db)
        resp = templates.TemplateResponse(
            request,
            "partials/ticket_drawer.html",
            {
                "ticket": ticket,
                "statuses": TICKET_STATUSES,
                "priorities": TICKET_PRIORITIES,
                "categories": TICKET_CATEGORIES,
                "active_members": wl["active_members"],
                "resolution_templates": RESOLUTION_TEMPLATES,
                "other_viewers": _other_ticket_viewers(ticket_id, current_name=actor_name),
                "is_windows_host": sys.platform.startswith("win"),
                "remote_online_ids": remote_hub.online_device_ids(),
        "relay_online_ips": relay.online_ips() | remote_hub.online_ips(),
                "current_user_role": normalize_role(getattr(request.state, "user_role", "admin"), default="admin"),
                "remediation_playbooks": list_playbooks(),
            },
        )
        resp.headers["HX-Trigger"] = json.dumps(
            {
                "toast": {"message": f"Updated {ticket.ticket_code} ({ticket.status}).", "type": "success"},
                "refreshWorkload": True,
                "refreshQueue": True,
            }
        )
        return resp

    return _redirect("/tickets", msg=f"Ticket {ticket.ticket_code} updated.")


@app.post("/tickets/{ticket_id}/rescan", response_class=HTMLResponse)
async def rescan_ticket_device(
    request: Request,
    ticket_id: int,
    db: Session = Depends(get_db),
):
    ticket = (
        db.query(Ticket)
        .options(
            joinedload(Ticket.device).joinedload(Device.vlan),
            joinedload(Ticket.ip_phone),
            joinedload(Ticket.assigned_member),
        )
        .filter(Ticket.id == ticket_id)
        .first()
    )
    if not ticket or not ticket.device:
        raise HTTPException(status_code=404, detail="Linked device not found")

    dev = ticket.device
    cred_candidates = resolve_credential_candidates(
        device=dev, vlan=dev.vlan, global_creds=_get_global_creds(db)
    )
    snmp_comms = _get_snmp_communities(_get_settings(db))
    specs = await collect_device_specs(
        ip=dev.ip_address,
        device_type=dev.device_type,
        ssh_port=dev.ssh_port or 22,
        winrm_port=dev.winrm_port or 5985,
        credentials=cred_candidates,
        snmp_communities=snmp_comms,
        known_open_ports=parse_open_ports_csv(dev.open_ports),
    )
    now = _utcnow()
    _apply_specs_to_device(dev, specs, now, db=db)
    if dev.hardware_summary:
        ticket.hardware_specs = dev.hardware_summary
    ticket.updated_at = now
    ticket.append_activity(
        f"Re-scanned {dev.hostname} ({dev.ip_address}) via {specs.method} — status: {dev.status}."
    )
    db.commit()
    db.refresh(ticket)

    wl = _build_team_workload(db)
    resp = templates.TemplateResponse(
        request,
        "partials/ticket_drawer.html",
        {
            "ticket": ticket,
            "statuses": TICKET_STATUSES,
            "priorities": TICKET_PRIORITIES,
            "categories": TICKET_CATEGORIES,
            "active_members": wl["active_members"],
            "resolution_templates": RESOLUTION_TEMPLATES,
            "other_viewers": _other_ticket_viewers(ticket_id, current_name=_current_actor(request)),
            "is_windows_host": sys.platform.startswith("win"),
            "remote_online_ids": remote_hub.online_device_ids(),
        "relay_online_ips": relay.online_ips() | remote_hub.online_ips(),
            "current_user_role": normalize_role(getattr(request.state, "user_role", "admin"), default="admin"),
            "remediation_playbooks": list_playbooks(),
        },
    )
    return _with_toast(
        resp,
        f"Re-scanned {dev.hostname} ({specs.method}: {dev.status}).",
        "success" if specs.alive else "info",
    )


@app.post("/tickets/{ticket_id}/delete")
def delete_ticket(ticket_id: int, db: Session = Depends(get_db)):
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if not ticket:
        return _redirect("/tickets", err="Ticket not found.")
    code = ticket.ticket_code
    db.delete(ticket)
    db.commit()
    return _redirect("/tickets", msg=f"Ticket {code} deleted.")


# ---------------------------------------------------------------------------
# Built-in Live Remote Screen (Zero-VNC Native Windows Agent + HTML5 Viewer)
# ---------------------------------------------------------------------------
@app.get("/devices/{device_id}/remote", response_class=HTMLResponse)
def device_remote_viewer(
    request: Request,
    device_id: int,
    _user: dict = Depends(require_roles("admin", "technician")),
    db: Session = Depends(get_db),
):
    device = (
        db.query(Device)
        .options(joinedload(Device.vlan))
        .filter(Device.id == device_id)
        .first()
    )
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    server_ip = _get_server_lan_ip()
    port = request.url.port or 8008
    script_url = f"http://{server_ip}:{port}/settings/remote-agent-script?host={server_ip}"
    remote_oneliner = (
        f'powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden '
        f'-Command "$p=Join-Path $env:TEMP \'NetTrack_Remote_Agent.ps1\'; irm \'{script_url}\' -OutFile $p; & $p -Install"'
    )
    settings = _get_settings(db)
    _get_or_create_remote_token(db)
    return templates.TemplateResponse(
        request,
        "remote_viewer.html",
        {
            "device": device,
            "viewer_mode": "device_hub",
            "ws_path": f"/ws/remote/viewer/{device.id}",
            "target_ip": device.ip_address,
            "agent_online": device.id in remote_hub.online_device_ids(),
            "server_lan_ip": server_ip,
            "server_port": port,
            "remote_oneliner": remote_oneliner,
            "require_consent": settings.get("remote_require_consent") == "true",
        },
    )


@app.get("/api/remote/online")
def api_remote_online():
    return JSONResponse({"agents": remote_hub.summary_list()})


@app.get("/settings/remote-agent-script")
def download_remote_agent_script(
    request: Request,
    host: str = Query(default=""),
    db: Session = Depends(get_db),
):
    clean_host = host.strip() or _get_server_lan_ip()
    port = request.url.port or 8008
    token = _get_or_create_remote_token(db)
    ps1 = build_remote_agent_ps1(clean_host, port, token)
    return Response(
        content=ps1,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="NetTrack_Remote_Agent.ps1"'},
    )


@app.get("/settings/remote-agent-installer")
def download_remote_agent_installer(
    request: Request,
    host: str = Query(default=""),
):
    clean_host = host.strip() or _get_server_lan_ip()
    port = request.url.port or 8008
    bat = build_remote_agent_bat(clean_host, port)
    return Response(
        content=bat,
        media_type="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="Install_NetTrack_Remote_Agent.bat"'},
    )


@app.post("/settings/remote-config")
def save_remote_config(
    remote_require_consent: str = Form(default=""),
    rotate_token: str = Form(default=""),
    db: Session = Depends(get_db),
):
    _set_setting(db, "remote_require_consent", "true" if remote_require_consent == "on" else "false")
    if rotate_token == "on":
        _set_setting(db, "remote_agent_token", secrets.token_urlsafe(24))
    db.commit()
    msg = "Live Remote Screen policy saved."
    if rotate_token == "on":
        msg += " Agent token rotated (re-deploy agent script to reconnect existing PCs)."
    return _redirect("/settings", msg=msg)


def _register_agent_device_sync(token: str, hostname: str, ip_param: str, user_param: str, ws_client_host: Optional[str]):
    """Validate agent token and upsert/mark Device Online off the asyncio event loop."""
    db = SessionLocal()
    try:
        expected_token = _get_or_create_remote_token(db)
        if not token or not secrets.compare_digest(token, expected_token):
            return None

        client_ip = ip_param or ws_client_host or "127.0.0.1"
        if client_ip == "::1":
            client_ip = "127.0.0.1"
        if client_ip.startswith("::ffff:"):
            client_ip = client_ip[7:]

        dev = db.query(Device).filter(Device.ip_address == client_ip).first()
        if dev is None and hostname:
            dev = db.query(Device).filter(Device.hostname.ilike(hostname)).first()
        if dev is None:
            dev = Device(
                hostname=hostname or f"HOST-{client_ip.replace('.', '-')}",
                device_type="PC",
                ip_address=client_ip,
                vlan_id=_infer_vlan_id(db, client_ip),
                status="Online",
                logged_in_user=user_param or None,
                last_checked=_utcnow(),
            )
            db.add(dev)
            db.commit()
            db.refresh(dev)
        else:
            device_id_val = dev.id
            dev_hostname_val = dev.hostname
            dev_ip_val = dev.ip_address
            dev_user_val = user_param or dev.logged_in_user or ""
            dev.status = "Online"
            dev.last_checked = _utcnow()
            if hostname and (dev.hostname.startswith("HOST-") or dev.hostname == dev.ip_address):
                dev.hostname = hostname
                dev_hostname_val = hostname
            if user_param:
                dev.logged_in_user = user_param
            try:
                db.commit()
            except Exception:
                # If a concurrent VLAN scan holds a brief row lock, still accept the live agent socket!
                db.rollback()
            return (device_id_val, dev_hostname_val, dev_ip_val, dev_user_val)

        return (dev.id, dev.hostname, dev.ip_address, user_param or dev.logged_in_user or "")
    finally:
        db.close()


@app.websocket("/ws/remote/agent")
async def ws_remote_agent(websocket: WebSocket):
    """Outbound WebSocket endpoint for target Windows PCs running NetTrack_Remote_Agent.ps1."""
    token = (websocket.query_params.get("token") or "").strip()
    hostname = (websocket.query_params.get("hostname") or "").strip()
    ip_param = (websocket.query_params.get("ip") or "").strip()
    user_param = (websocket.query_params.get("user") or "").strip()
    ws_client_host = websocket.client.host if websocket.client else "127.0.0.1"

    reg = await asyncio.to_thread(
        _register_agent_device_sync, token, hostname, ip_param, user_param, ws_client_host
    )
    if reg is None:
        await websocket.close(code=4403, reason="Invalid remote agent token")
        return
    device_id, dev_hostname, dev_ip, dev_user = reg

    await websocket.accept()
    session = await remote_hub.register_agent(
        device_id=device_id,
        hostname=dev_hostname,
        ip_address=dev_ip,
        logged_in_user=dev_user,
        websocket=websocket,
    )
    try:
        while True:
            msg = await websocket.receive()
            if msg.get("type") == "websocket.disconnect":
                break
            if msg.get("bytes") is not None:
                await remote_hub.relay_frame(session, msg["bytes"])
            elif msg.get("text") is not None:
                await remote_hub.relay_agent_event(session, msg["text"])
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        await remote_hub.unregister_agent(device_id, websocket)


@app.websocket("/ws/remote/viewer/{device_id}")
async def ws_remote_viewer(websocket: WebSocket, device_id: int):
    """Authenticated IT admin/technician HTML5 Canvas viewer WebSocket."""
    db = SessionLocal()
    viewer_user: dict = {"user_id": None, "username": "local_admin", "role": "admin"}
    try:
        settings = _get_settings(db)
        auth_active = _is_auth_active(db)
        admin_actor = "IT Admin"
        if auth_active:
            sess = _resolve_session_user(db, websocket.cookies.get(SESSION_COOKIE_NAME))
            if not sess:
                await websocket.close(code=4401, reason="IT Staff sign-in required")
                return
            viewer_user = {
                "user_id": sess.get("user_id"),
                "username": sess["username"],
                "role": normalize_role(sess.get("role")),
            }
            if viewer_user["role"] not in ("admin", "technician"):
                dev_denied = db.query(Device).filter(Device.id == device_id).first()
                log_audit_event(
                    None,
                    "ACCESS_DENIED",
                    user=viewer_user,
                    request=websocket,
                    device=dev_denied,
                    status="denied",
                    details={"path": f"/ws/remote/viewer/{device_id}", "required_roles": ["admin", "technician"]},
                )
                await websocket.close(code=4403, reason="Forbidden: admin or technician role required")
                return
            admin_actor = f"{sess['full_name']} ({sess['username']})" if sess.get("full_name") else sess["username"]
        dev = db.query(Device).filter(Device.id == device_id).first()
        if not dev:
            await websocket.close(code=4404, reason="Device not found")
            return
        dev_hostname = dev.hostname
        dev_ip = dev.ip_address
        default_consent = settings.get("remote_require_consent") == "true"
    finally:
        db.close()

    qp = websocket.query_params
    fps = max(2, min(15, int(qp.get("fps", "10") or "10")))
    quality = max(30, min(90, int(qp.get("quality", "65") or "65")))
    try:
        scale = max(0.35, min(1.0, float(qp.get("scale", "0.75") or "0.75")))
    except ValueError:
        scale = 0.75
    view_only = qp.get("view_only") == "1"
    require_consent = default_consent or (qp.get("require_consent") == "1")

    await websocket.accept()
    started_ts = time.time()
    viewer_ip = extract_actor_ip(websocket) or "unknown"

    # Audit log start of remote session
    log_audit_event(
        None,
        "REMOTE_SESSION_START",
        user=viewer_user,
        request=websocket,
        target_device_id=device_id,
        target_hostname=dev_hostname,
        target_ip=dev_ip,
        status="success",
        details={"mode": "device_hub", "view_only": view_only},
    )
    db = SessionLocal()
    try:
        dev_obj = db.query(Device).filter(Device.id == device_id).first()
        if dev_obj:
            _log_device_event(
                db,
                dev_obj,
                "remote_session",
                "info",
                f"Live Remote Screen opened on {dev_hostname} ({dev_ip}) by {admin_actor} from {viewer_ip}",
            )
            db.commit()
    finally:
        db.close()

    attached = False
    session = await remote_hub.attach_viewer(
        device_id,
        websocket,
        view_only=view_only,
        fps=fps,
        quality=quality,
        scale=scale,
        require_consent=require_consent,
    )
    if session is not None:
        attached = True
    else:
        await websocket.send_text(json.dumps({"type": "waiting_for_agent"}))

    async def _poll_attach_loop():
        nonlocal attached, session
        while not attached:
            await asyncio.sleep(1.5)
            s = await remote_hub.attach_viewer(
                device_id,
                websocket,
                view_only=view_only,
                fps=fps,
                quality=quality,
                scale=scale,
                require_consent=require_consent,
            )
            if s is not None:
                session = s
                attached = True
                break

    poll_task = asyncio.create_task(_poll_attach_loop()) if not attached else None
    INPUT_EVENTS = {
        "mouse_move", "mouse_down", "mouse_up", "mouse_wheel",
        "key_down", "key_up", "type_text", "clipboard_set", "clipboard_get", "special_key",
    }

    try:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            mtype = msg.get("type", "")
            if mtype == "set_view_only":
                view_only = bool(msg.get("view_only", False))
                await remote_hub.update_viewer_opts(device_id, websocket, view_only=view_only)
                continue

            cur_agent = remote_hub.get_agent(device_id)
            if not cur_agent:
                continue

            if mtype in ("set_quality", "switch_monitor"):
                await remote_hub.send_to_agent(cur_agent, msg)
            elif mtype in INPUT_EVENTS:
                if not remote_hub.is_viewer_view_only(device_id, websocket):
                    await remote_hub.send_to_agent(cur_agent, msg)
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        if poll_task is not None:
            poll_task.cancel()
        await remote_hub.detach_viewer(device_id, websocket)
        elapsed = int(time.time() - started_ts)
        log_audit_event(
            None,
            "REMOTE_SESSION_END",
            user=viewer_user,
            request=websocket,
            target_device_id=device_id,
            target_hostname=dev_hostname,
            target_ip=dev_ip,
            status="success",
            details={"mode": "device_hub", "duration_seconds": elapsed},
        )
        if elapsed >= 2:
            db = SessionLocal()
            try:
                dev_obj = db.query(Device).filter(Device.id == device_id).first()
                if dev_obj:
                    _log_device_event(
                        db,
                        dev_obj,
                        "remote_session",
                        "info",
                        f"Live Remote Screen ended on {dev_hostname} after {elapsed}s ({admin_actor})",
                    )
                    db.commit()
            finally:
                db.close()


# ---------------------------------------------------------------------------
# Built-in IP-Keyed Live Remote Support Viewer & Python Inventory Agent Relay
# ---------------------------------------------------------------------------
def _apply_relay_inventory_to_db(ip_address: str, inv: dict) -> None:
    """Persist hardware/OS inventory received from agent/client_agent.py into SQLite."""
    clean_ip = (ip_address or "").strip()
    if not clean_ip or not isinstance(inv, dict):
        return
    db = SessionLocal()
    try:
        now = _utcnow()
        hostname = str(inv.get("hostname") or "").strip()
        dev = db.query(Device).filter(Device.ip_address == clean_ip).first()
        if dev is None:
            dev = Device(
                hostname=hostname or f"HOST-{clean_ip.replace('.', '-')}",
                device_type="Server" if "server" in str(inv.get("os_firmware") or "").lower() else "PC",
                ip_address=clean_ip,
                vlan_id=_infer_vlan_id(db, clean_ip),
                status="Online",
            )
            db.add(dev)
        elif hostname and (
            not dev.hostname
            or dev.hostname == clean_ip
            or dev.hostname.startswith("HOST-")
        ):
            dev.hostname = hostname

        mac = str(inv.get("mac_address") or "").strip().replace("-", ":").upper()
        if mac and len(mac) == 17:
            dev.mac_address = mac
            dev.vendor = dev.vendor or lookup_oui_vendor(mac)
        if inv.get("os_firmware"):
            dev.os_firmware = str(inv["os_firmware"])[:120]
        if inv.get("os_build"):
            dev.os_build = str(inv["os_build"])[:120]
        if inv.get("manufacturer"):
            dev.manufacturer = str(inv["manufacturer"])[:120]
            dev.vendor = dev.vendor or dev.manufacturer
        if inv.get("model"):
            dev.model = str(inv["model"])[:120]
        if inv.get("serial_number"):
            dev.serial_number = str(inv["serial_number"])[:120]
        if inv.get("cpu_model"):
            dev.cpu_model = str(inv["cpu_model"])[:160]
        if inv.get("cpu_cores") is not None:
            try:
                dev.cpu_cores = int(inv["cpu_cores"])
            except (TypeError, ValueError):
                pass
        if inv.get("ram_gb") is not None:
            try:
                dev.ram_gb = float(inv["ram_gb"])
            except (TypeError, ValueError):
                pass
        if inv.get("storage_total_gb") is not None:
            try:
                dev.storage_total_gb = float(inv["storage_total_gb"])
            except (TypeError, ValueError):
                pass
        if inv.get("storage_free_gb") is not None:
            try:
                dev.storage_free_gb = float(inv["storage_free_gb"])
            except (TypeError, ValueError):
                pass
        if inv.get("disk_details"):
            dev.disk_details = str(inv["disk_details"])[:500]
        if inv.get("logged_in_user"):
            dev.logged_in_user = str(inv["logged_in_user"])[:120]
        if inv.get("uptime"):
            dev.uptime = str(inv["uptime"])[:120]

        dev.status = "Online"
        dev.last_checked = now
        dev.last_scanned = now
        dev.last_scan_method = "Remote Agent"
        dev.last_scan_error = None
        db.commit()
    finally:
        db.close()


@app.get("/agent/client_agent.py")
def download_python_client_agent():
    """Serve the standalone Python Live Control client agent for easy download onto LAN PCs."""
    agent_file = BASE_DIR / "agent" / "client_agent.py"
    if not agent_file.is_file():
        raise HTTPException(status_code=404, detail="client_agent.py not found")
    return FileResponse(
        path=str(agent_file),
        media_type="text/x-python; charset=utf-8",
        filename="client_agent.py",
    )


@app.get("/agent/requirements.txt")
def download_python_client_requirements():
    """Serve agent/requirements.txt for installing Python Live Control client dependencies."""
    req_file = BASE_DIR / "agent" / "requirements.txt"
    if not req_file.is_file():
        raise HTTPException(status_code=404, detail="agent/requirements.txt not found")
    return FileResponse(
        path=str(req_file),
        media_type="text/plain; charset=utf-8",
        filename="requirements.txt",
    )


@app.post("/devices/{device_id}/push-remote-agent")
async def push_remote_agent_to_device(
    request: Request,
    device_id: int,
    _user: dict = Depends(require_roles("admin", "technician")),
    db: Session = Depends(get_db),
):
    """1-click remote push: copy NetTrack_Remote_Agent.ps1 via SMB and launch it inside the
    target PC's active interactive desktop session via an INTERACTIVE (S-1-5-4) Scheduled Task."""
    device = (
        db.query(Device)
        .options(joinedload(Device.vlan), joinedload(Device.events))
        .filter(Device.id == device_id)
        .first()
    )
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    cred_candidates = resolve_credential_candidates(
        device=device, vlan=device.vlan, global_creds=_get_global_creds(db)
    )
    server_ip = _get_server_lan_ip()
    port = request.url.port or 8008
    token = _get_or_create_remote_token(db)
    ps1_content = build_remote_agent_ps1(server_ip, port, token)

    ok, detail = await asyncio.to_thread(
        push_remote_agent_sync,
        device.ip_address,
        cred_candidates,
        ps1_content,
        device.hostname,
        device.domain_workgroup,
    )
    if ok:
        _log_device_event(
            db,
            device,
            "remote_session",
            "info",
            f"Pushed Live Remote Agent to {device.hostname} ({device.ip_address}) by {_current_actor(request)}",
        )
        db.commit()

    accept = (request.headers.get("accept") or "").lower()
    if request.headers.get("HX-Request"):
        resp = Response(status_code=200, content="")
        return _with_toast(resp, detail, "success" if ok else "error")
    if "application/json" in accept:
        return JSONResponse({"ok": ok, "message": detail}, status_code=200 if ok else 400)
    if ok:
        return _redirect("/devices", msg=detail)
    return _redirect("/devices", err=detail)


@app.post("/api/devices/push-remote-agent-bulk")
async def push_remote_agent_bulk(
    request: Request,
    current_user: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """Admin-only bulk SMB push of NetTrack_Remote_Agent.ps1 to online Windows PCs."""
    from concurrent.futures import ThreadPoolExecutor

    body = {}
    try:
        raw = await request.body()
        if raw:
            body = json.loads(raw)
    except Exception:
        body = {}

    vlan_id_filter = body.get("vlan_id")
    only_missing = bool(body.get("only_missing", True))
    max_limit = max(1, min(int(body.get("limit") or 200), 500))

    server_ip = _get_server_lan_ip()
    port = request.url.port or 8008
    token = _get_or_create_remote_token(db)
    ps1_content = build_remote_agent_ps1(server_ip, port, token)
    global_creds = _get_global_creds(db)

    q = (
        db.query(Device)
        .options(joinedload(Device.vlan))
        .filter(
            Device.device_type == "PC",
            Device.status == "Online",
            Device.ip_address.isnot(None),
            Device.ip_address != "",
        )
        .order_by(Device.ip_address.asc())
    )
    if vlan_id_filter:
        q = q.filter(Device.vlan_id == int(vlan_id_filter))

    candidates = q.limit(max_limit).all()
    jobs = []
    skipped_connected = 0
    for dev in candidates:
        if dev.ip_address.strip() == server_ip:
            skipped_connected += 1
            continue
        already_live = bool(
            remote_hub.get_agent(dev.id) is not None
            or relay.is_online(dev.ip_address)
        )
        if only_missing and already_live:
            skipped_connected += 1
            continue
        creds = resolve_credential_candidates(
            device=dev, vlan=dev.vlan, global_creds=global_creds
        )
        jobs.append((dev.id, dev.hostname, dev.ip_address.strip(), dev.domain_workgroup, creds))

    def _run_one(item):
        dev_id, hostname, ip_addr, dom, creds = item
        ok, detail = push_remote_agent_sync(
            ip_addr,
            creds,
            ps1_content,
            hostname_hint=hostname,
            domain_hint=dom,
        )
        return {
            "device_id": dev_id,
            "hostname": hostname,
            "ip_address": ip_addr,
            "ok": bool(ok),
            "detail": detail,
        }

    def _run_batch():
        if not jobs:
            return []
        with ThreadPoolExecutor(max_workers=4) as pool:
            return list(pool.map(_run_one, jobs))

    results = await asyncio.to_thread(_run_batch)
    succeeded = sum(1 for r in results if r["ok"])
    failed = len(results) - succeeded

    log_audit_event(
        db,
        "REMOTE_AGENT_BULK_PUSH",
        user=current_user,
        request=request,
        status="success" if failed == 0 else "error",
        details={
            "targeted": len(jobs),
            "skipped_connected": skipped_connected,
            "succeeded": succeeded,
            "failed": failed,
            "only_missing": only_missing,
            "vlan_id": vlan_id_filter,
        },
    )

    return JSONResponse(
        {
            "ok": True,
            "targeted": len(jobs),
            "skipped_connected": skipped_connected,
            "succeeded": succeeded,
            "failed": failed,
            "results": results,
        }
    )


@app.get("/api/remote/agents")
def api_remote_agents():
    """Return all currently connected IP-keyed remote client agents."""
    agents = relay.get_online_agents()
    return JSONResponse({"agents": agents, "count": len(agents)})


@app.get("/remote/{ip_address}", response_class=HTMLResponse)
def ip_remote_viewer(
    request: Request,
    ip_address: str,
    _user: dict = Depends(require_roles("admin", "technician")),
    db: Session = Depends(get_db),
):
    """Render the built-in Live Remote Support Viewer targeting a client IP address."""
    clean_ip = ip_address.strip()
    dev = (
        db.query(Device)
        .options(joinedload(Device.vlan))
        .filter(Device.ip_address == clean_ip)
        .first()
    )
    server_ip = _get_server_lan_ip()
    port = request.url.port or 8008
    agent_info = next((a for a in relay.get_online_agents() if a["ip_address"] == clean_ip), None)
    device_ctx = dev if dev is not None else {
        "id": None,
        "hostname": (agent_info["hostname"] if agent_info and agent_info.get("hostname") else f"HOST-{clean_ip.replace('.', '-')}"),
        "ip_address": clean_ip,
        "device_type": "PC",
        "os_firmware": (agent_info.get("inventory", {}).get("os_firmware") if agent_info else None),
        "vlan": None,
    }
    agent_cmd = f"python agent/client_agent.py --server {server_ip} --port {port}"
    return templates.TemplateResponse(
        request,
        "remote_viewer.html",
        {
            "device": device_ctx,
            "viewer_mode": "ip_relay",
            "ws_path": f"/ws/viewer/{clean_ip}",
            "target_ip": clean_ip,
            "agent_online": relay.is_online(clean_ip) or (remote_hub.get_agent_by_ip(clean_ip) is not None),
            "server_lan_ip": server_ip,
            "server_port": port,
            "remote_oneliner": agent_cmd,
            "require_consent": False,
        },
    )


@app.websocket("/ws/agent/{ip_address}")
async def ws_ip_agent(websocket: WebSocket, ip_address: str):
    """Outbound WebSocket endpoint for Python client agents (`agent/client_agent.py`)."""
    clean_ip = ip_address.strip() or (websocket.client.host if websocket.client else "127.0.0.1")
    await websocket.accept()
    await relay.connect_agent(clean_ip, websocket)
    try:
        while True:
            msg = await websocket.receive()
            if msg.get("type") == "websocket.disconnect":
                break
            if msg.get("bytes") is not None:
                await relay.broadcast_frame(clean_ip, msg["bytes"])
            elif msg.get("text") is not None:
                try:
                    payload = json.loads(msg["text"])
                except ValueError:
                    continue
                mtype = str(payload.get("type") or "")
                if mtype == "inventory":
                    inv_data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
                    await relay.update_inventory(clean_ip, inv_data)
                    await asyncio.to_thread(_apply_relay_inventory_to_db, clean_ip, inv_data)
                elif mtype in ("status", "error", "control_state", "pong"):
                    await relay.broadcast_agent_status(clean_ip, payload)
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        await relay.disconnect_agent(clean_ip, websocket)


_BRIDGE_KEY_TO_VK: Dict[str, int] = {
    "backspace": 0x08, "tab": 0x09, "enter": 0x0D, "return": 0x0D,
    "shift": 0x10, "ctrl": 0x11, "control": 0x11, "alt": 0x12,
    "pause": 0x13, "capslock": 0x14, "escape": 0x1B, "esc": 0x1B,
    " ": 0x20, "space": 0x20, "pageup": 0x21, "pagedown": 0x22,
    "end": 0x23, "home": 0x24, "arrowleft": 0x25, "left": 0x25,
    "arrowup": 0x26, "up": 0x26, "arrowright": 0x27, "right": 0x27,
    "arrowdown": 0x28, "down": 0x28, "insert": 0x2D, "delete": 0x2E,
    "win": 0x5B, "meta": 0x5B,
    "f1": 0x70, "f2": 0x71, "f3": 0x72, "f4": 0x73, "f5": 0x74, "f6": 0x75,
    "f7": 0x76, "f8": 0x77, "f9": 0x78, "f10": 0x79, "f11": 0x7A, "f12": 0x7B,
}


async def _forward_ip_event_to_hub(hub_device_id: int, viewer_ws: WebSocket, event: dict) -> None:
    """Translate IP-relay JSON viewer events into native Windows remote_hub agent commands."""
    etype = str(event.get("type") or "")
    if etype == "set_control":
        enabled = bool(event.get("enabled", False))
        await remote_hub.update_viewer_opts(hub_device_id, viewer_ws, view_only=not enabled)
        try:
            await viewer_ws.send_text(json.dumps({"type": "control_state", "enabled": enabled}))
        except Exception:
            pass
        return

    cur_agent = remote_hub.get_agent(hub_device_id)
    if cur_agent is None:
        return

    if etype == "set_quality":
        await remote_hub.send_to_agent(
            cur_agent,
            {
                "type": "set_quality",
                "fps": int(event.get("fps", 10)),
                "quality": int(event.get("quality", 65)),
                "scale": float(event.get("scale", 0.75)),
            },
        )
        return

    if remote_hub.is_viewer_view_only(hub_device_id, viewer_ws):
        return

    if etype == "mouse_move":
        await remote_hub.send_to_agent(cur_agent, {"type": "mouse_move", "x": event.get("x", 0), "y": event.get("y", 0)})
    elif etype == "mouse_click":
        btn = str(event.get("button") or "left")
        x, y = event.get("x", 0), event.get("y", 0)
        await remote_hub.send_to_agent(cur_agent, {"type": "mouse_down", "x": x, "y": y, "button": btn})
        await remote_hub.send_to_agent(cur_agent, {"type": "mouse_up", "x": x, "y": y, "button": btn})
    elif etype == "mouse_double_click":
        btn = str(event.get("button") or "left")
        x, y = event.get("x", 0), event.get("y", 0)
        for _ in range(2):
            await remote_hub.send_to_agent(cur_agent, {"type": "mouse_down", "x": x, "y": y, "button": btn})
            await remote_hub.send_to_agent(cur_agent, {"type": "mouse_up", "x": x, "y": y, "button": btn})
    elif etype == "mouse_scroll":
        delta = int(event.get("delta_y", event.get("delta", 0)))
        await remote_hub.send_to_agent(cur_agent, {"type": "mouse_wheel", "delta": delta})
    elif etype == "type_text":
        await remote_hub.send_to_agent(cur_agent, {"type": "type_text", "text": str(event.get("text") or "")})
    elif etype == "key_press":
        raw_k = str(event.get("key") or "").strip().lower()
        vk = _BRIDGE_KEY_TO_VK.get(raw_k)
        if vk is None and len(raw_k) == 1 and raw_k.isalnum():
            vk = ord(raw_k.upper())
        if vk:
            await remote_hub.send_to_agent(cur_agent, {"type": "key_down", "vk": vk})
            await remote_hub.send_to_agent(cur_agent, {"type": "key_up", "vk": vk})
    elif etype == "hotkey":
        keys = [str(k).strip().lower() for k in (event.get("keys") or []) if str(k).strip()]
        if set(keys) == {"ctrl", "shift", "esc"}:
            await remote_hub.send_to_agent(cur_agent, {"type": "special_key", "action": "task_mgr"})
            return
        vks: List[int] = []
        for k in keys:
            vk = _BRIDGE_KEY_TO_VK.get(k)
            if vk is None and len(k) == 1 and k.isalnum():
                vk = ord(k.upper())
            if vk:
                vks.append(vk)
        for vk in vks:
            await remote_hub.send_to_agent(cur_agent, {"type": "key_down", "vk": vk})
        for vk in reversed(vks):
            await remote_hub.send_to_agent(cur_agent, {"type": "key_up", "vk": vk})


@app.websocket("/ws/viewer/{ip_address}")
async def ws_ip_viewer(websocket: WebSocket, ip_address: str):
    """Browser viewer WebSocket for `/remote/{ip_address}` supporting both Python relay agents
    and pushed native Windows agents (`remote_hub`) seamlessly."""
    clean_ip = ip_address.strip()
    viewer_user: dict = {"user_id": None, "username": "local_admin", "role": "admin"}
    target_dev_id: Optional[int] = None
    target_host: Optional[str] = None
    db = SessionLocal()
    try:
        dev_match = db.query(Device).filter(Device.ip_address == clean_ip).first()
        if dev_match:
            target_dev_id = dev_match.id
            target_host = dev_match.hostname
        if _is_auth_active(db):
            sess = _resolve_session_user(db, websocket.cookies.get(SESSION_COOKIE_NAME))
            if not sess:
                await websocket.close(code=4401, reason="IT Staff sign-in required")
                return
            viewer_user = {
                "user_id": sess.get("user_id"),
                "username": sess["username"],
                "role": normalize_role(sess.get("role")),
            }
            if viewer_user["role"] not in ("admin", "technician"):
                log_audit_event(
                    None,
                    "ACCESS_DENIED",
                    user=viewer_user,
                    request=websocket,
                    target_device_id=target_dev_id,
                    target_hostname=target_host,
                    target_ip=clean_ip,
                    status="denied",
                    details={"path": f"/ws/viewer/{clean_ip}", "required_roles": ["admin", "technician"]},
                )
                await websocket.close(code=4403, reason="Forbidden: admin or technician role required")
                return
    finally:
        db.close()

    await websocket.accept()
    started_ts = time.time()
    log_audit_event(
        None,
        "REMOTE_SESSION_START",
        user=viewer_user,
        request=websocket,
        target_device_id=target_dev_id,
        target_hostname=target_host,
        target_ip=clean_ip,
        status="success",
        details={"mode": "ip_relay"},
    )
    hub_device_id: Optional[int] = None
    relay_attached = False

    if relay.is_online(clean_ip):
        relay_attached = True
        await relay.connect_viewer(clean_ip, websocket)
    else:
        hub_agent = remote_hub.get_agent_by_ip(clean_ip)
        if hub_agent is not None:
            hub_device_id = hub_agent.device_id
            await remote_hub.attach_viewer(
                hub_device_id,
                websocket,
                view_only=True,
                fps=10,
                quality=65,
                scale=0.75,
                require_consent=False,
            )
        else:
            relay_attached = True
            await relay.connect_viewer(clean_ip, websocket)

    async def _poll_hub_bridge():
        nonlocal hub_device_id, relay_attached
        while hub_device_id is None and not relay.is_online(clean_ip):
            await asyncio.sleep(1.5)
            if relay.is_online(clean_ip):
                break
            ha = remote_hub.get_agent_by_ip(clean_ip)
            if ha is not None:
                if relay_attached:
                    await relay.disconnect_viewer(clean_ip, websocket)
                    relay_attached = False
                hub_device_id = ha.device_id
                await remote_hub.attach_viewer(
                    hub_device_id,
                    websocket,
                    view_only=True,
                    fps=10,
                    quality=65,
                    scale=0.75,
                    require_consent=False,
                )
                break

    poll_task = asyncio.create_task(_poll_hub_bridge()) if (hub_device_id is None and not relay.is_online(clean_ip)) else None
    try:
        while True:
            raw = await websocket.receive_text()
            try:
                event = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            if event.get("type") == "ping":
                await websocket.send_text(json.dumps({"type": "pong"}))
                continue
            if hub_device_id is not None:
                await _forward_ip_event_to_hub(hub_device_id, websocket, event)
            else:
                await relay.send_control_event(clean_ip, event)
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        if poll_task is not None:
            poll_task.cancel()
        if hub_device_id is not None:
            await remote_hub.detach_viewer(hub_device_id, websocket)
        if relay_attached:
            await relay.disconnect_viewer(clean_ip, websocket)
        log_audit_event(
            None,
            "REMOTE_SESSION_END",
            user=viewer_user,
            request=websocket,
            target_device_id=target_dev_id or hub_device_id,
            target_hostname=target_host,
            target_ip=clean_ip,
            status="success",
            details={"mode": "ip_relay", "duration_seconds": int(time.time() - started_ts)},
        )


# ---------------------------------------------------------------------------
# Security Audit Logs UI (Admin & Manager only)
# ---------------------------------------------------------------------------
AUDIT_ACTION_OPTIONS = [
    "REMOTE_SESSION_START",
    "REMOTE_SESSION_END",
    "FILE_UPLOAD",
    "FILE_DOWNLOAD",
    "FILE_DELETE",
    "ROLE_CHANGED",
    "USER_CREATED",
    "LOGIN_SUCCESS",
    "LOGIN_FAILED",
    "ACCESS_DENIED",
    "IP_PHONE_CREATED",
    "IP_PHONE_UPDATED",
    "IP_PHONE_DELETED",
    "IP_PHONE_SUBNET_SCANNED",
    "IP_PHONE_CSV_IMPORTED",
    "SWITCH_PORTS_SYNCED",
]


@app.get("/help", response_class=HTMLResponse)
def help_guide_page(
    request: Request,
    db: Session = Depends(get_db),
):
    """Built-in NetTrack Server Help & User Guide accessible to all authenticated users."""
    return templates.TemplateResponse(
        request,
        "help.html",
        {
            **_nav_context(db, request),
            "active_page": "help",
        },
    )


@app.get("/ip-phones", response_class=HTMLResponse)
def ip_phones_page(
    request: Request,
    q: str = Query(default=""),
    department: str = Query(default=""),
    voice_vlan: str = Query(default=""),
    switch_name: str = Query(default=""),
    registration_status: str = Query(default=""),
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    """IP Phone asset directory view for IT staff (Admin, Manager, Technician)."""
    current_user = get_current_user(request, db)
    role = normalize_role(current_user.get("role"))
    if role not in ("admin", "manager", "technician"):
        log_audit_event(
            None,
            "ACCESS_DENIED",
            user=current_user,
            request=request,
            status="denied",
            details={"path": "/ip-phones", "method": "GET", "required_roles": ["admin", "manager", "technician"]},
        )
        return templates.TemplateResponse(
            request,
            "forbidden.html",
            {
                **_nav_context(db, request),
                "active_page": "ip_phones",
                "detail": "IP Phone directory management is restricted to Administrators, Managers, and Technicians.",
            },
            status_code=403,
        )

    phones = build_ip_phones_query(
        db,
        q=q or None,
        department=department or None,
        voice_vlan=voice_vlan or None,
        switch_name=switch_name or None,
        registration_status=registration_status or None,
    ).all()
    all_phones = db.query(IpPhone).all()
    departments = sorted({p.department for p in all_phones if p.department})
    voice_vlans = sorted({p.voice_vlan for p in all_phones if p.voice_vlan})
    switches = sorted({p.switch_name for p in all_phones if p.switch_name})

    return templates.TemplateResponse(
        request,
        "ip_phones.html",
        {
            **_nav_context(db, request),
            "active_page": "ip_phones",
            "phones": phones,
            "total_phones": len(all_phones),
            "online_phones": sum(1 for p in all_phones if p.registration_status == "online"),
            "departments": departments,
            "voice_vlans": voice_vlans,
            "switches": switches,
            "filters": {
                "q": q,
                "department": department,
                "voice_vlan": voice_vlan,
                "switch_name": switch_name,
                "registration_status": registration_status,
            },
            "msg": msg,
            "err": err,
        },
    )


@app.get("/audit-logs", response_class=HTMLResponse)
def audit_logs_page(
    request: Request,
    action: str = Query(default=""),
    actor_username: str = Query(default=""),
    target_device_id: str = Query(default=""),
    status: str = Query(default=""),
    date_from: str = Query(default=""),
    date_to: str = Query(default=""),
    db: Session = Depends(get_db),
):
    """Read-only Security Audit Logs view restricted to Admin and Manager roles."""
    current_user = get_current_user(request, db)
    if normalize_role(current_user.get("role")) not in ("admin", "manager"):
        log_audit_event(
            None,
            "ACCESS_DENIED",
            user=current_user,
            request=request,
            status="denied",
            details={"path": "/audit-logs", "method": "GET", "required_roles": ["admin", "manager"]},
        )
        return templates.TemplateResponse(
            request,
            "forbidden.html",
            {
                **_nav_context(db, request),
                "active_page": "audit_logs",
                "detail": "Access to Security Audit Logs is restricted to Administrators and Managers.",
            },
            status_code=403,
        )

    parsed_dev_id = int(target_device_id) if target_device_id.strip().isdigit() else None
    logs = (
        build_audit_log_query(
            db,
            action=action or None,
            actor_username=actor_username or None,
            target_device_id=parsed_dev_id,
            status=status or None,
            date_from=date_from or None,
            date_to=date_to or None,
        )
        .limit(200)
        .all()
    )
    return templates.TemplateResponse(
        request,
        "audit_logs.html",
        {
            **_nav_context(db, request),
            "active_page": "audit_logs",
            "logs": logs,
            "action_options": AUDIT_ACTION_OPTIONS,
            "filters": {
                "action": action,
                "actor_username": actor_username,
                "target_device_id": target_device_id,
                "status": status,
                "date_from": date_from,
                "date_to": date_to,
            },
        },
    )


# ---------------------------------------------------------------------------
# Private One-Way Drop Box & Per-PC File Transfer Endpoints
# ---------------------------------------------------------------------------
def _require_localhost(request: Request) -> None:
    if not is_localhost_request(request):
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Drop Inbox is only accessible from the server PC (localhost).",
        )


@app.get("/drop", response_class=HTMLResponse)
async def drop_box_page(
    request: Request,
    db: Session = Depends(get_db),
):
    """Public upload-only drop box. Never lists existing files, folders, or downloads."""
    identity = await resolve_sender_identity(request, db)
    return templates.TemplateResponse(
        request,
        "drop_box.html",
        {
            "sender_ip": identity["ip"],
            "sender_hostname": identity["hostname"],
        },
    )


@app.post("/api/drop/upload")
async def drop_box_upload(
    request: Request,
    sender_name: str = Form(default=""),
    files: Optional[List[UploadFile]] = File(default=None),
    file: Optional[UploadFile] = File(default=None),
    db: Session = Depends(get_db),
):
    """Accept one or more files from any LAN PC and store under sender-specific folder."""
    incoming: List[UploadFile] = []
    if files:
        incoming.extend([f for f in files if f is not None and f.filename])
    if file is not None and file.filename:
        incoming.append(file)

    if not incoming:
        raise HTTPException(status_code=400, detail="Please choose at least one file to send.")

    identity = await resolve_sender_identity(request, db, sender_name=sender_name)
    folder_name = identity["folder_name"] or "unknown"
    matched_device = identity.get("device")

    saved_items: List[dict] = []
    try:
        for item in incoming:
            try:
                saved = await save_drop_upload_file(item, folder_name=folder_name)
                if saved is not None:
                    saved_items.append(saved)
                    log_audit_event(
                        db,
                        "FILE_UPLOAD",
                        request=request,
                        device=matched_device,
                        target_hostname=identity.get("hostname"),
                        target_ip=identity.get("ip"),
                        resource_path=f"{folder_name}/{saved['filename']}",
                        status="success",
                        actor_username=identity.get("sender_name") or identity.get("ip") or "lan_sender",
                        actor_role="sender",
                        details={"file_size_bytes": saved["size_bytes"], "via": "drop_box"},
                    )
            finally:
                await item.close()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if not saved_items:
        raise HTTPException(status_code=400, detail="Uploaded file(s) were empty.")

    return JSONResponse(
        {
            "ok": True,
            "message": "Sent successfully",
            "count": len(saved_items),
            "uploaded": saved_items,
        }
    )


@app.get("/drop/inbox", response_class=HTMLResponse)
def drop_box_inbox_page(
    request: Request,
    _user: dict = Depends(require_roles("admin", "technician")),
    db: Session = Depends(get_db),
):
    """Strictly localhost-only viewer for received Private Drop Box files."""
    _require_localhost(request)
    folders, total_files, total_bytes = list_dropbox_inbox()
    port = request.url.port or 8008
    drop_url = f"http://{_get_server_lan_ip()}:{port}/drop"
    return templates.TemplateResponse(
        request,
        "drop_inbox.html",
        {
            **_nav_context(db, request),
            "active_page": "drop_inbox",
            "folders": folders,
            "total_files": total_files,
            "total_size_label": format_bytes(total_bytes),
            "dropbox_path": str(SECURE_DROPBOX_DIR.resolve()),
            "drop_url": drop_url,
        },
    )


@app.get("/api/drop/download/{folder}/{filename}")
def drop_box_download(
    request: Request,
    folder: str,
    filename: str,
    current_user: dict = Depends(require_roles("admin", "technician")),
):
    """Strictly localhost-only file download with strict path-traversal protection."""
    _require_localhost(request)
    target = resolve_dropbox_file(folder, filename)
    if target is None:
        raise HTTPException(status_code=404, detail="File not found")
    log_audit_event(
        None,
        "FILE_DOWNLOAD",
        user=current_user,
        request=request,
        resource_path=f"{folder}/{target.name}",
        status="success",
        details={"file_size_bytes": target.stat().st_size, "via": "drop_inbox"},
    )
    return FileResponse(target, filename=target.name)


@app.post("/api/drop/open-folder")
def drop_box_open_folder(
    request: Request,
    folder: Optional[str] = Query(default=None),
    _user: dict = Depends(require_roles("admin", "technician")),
):
    """Strictly localhost-only action to open the Drop Box folder in Windows Explorer."""
    _require_localhost(request)
    target_dir = resolve_dropbox_folder(folder)
    if target_dir is None:
        raise HTTPException(status_code=404, detail="Drop Box folder not found")

    try:
        if sys.platform.startswith("win"):
            subprocess.Popen(["explorer", str(target_dir)])
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(target_dir)])
        else:
            subprocess.Popen(["xdg-open", str(target_dir)])
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Could not open folder: {exc}")

    return JSONResponse({"ok": True, "path": str(target_dir)})


@app.get("/api/devices/{device_id}/files")
def list_device_transfer_files(
    device_id: int,
    _user: dict = Depends(require_roles("admin", "technician")),
    db: Session = Depends(get_db),
):
    """List files inside an individual device's isolated file transfer folder."""
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    folder = get_device_transfer_folder(device)
    files = list_device_folder_files(folder)
    return JSONResponse({"device_id": device.id, "folder": folder, "files": files})


@app.post("/api/devices/{device_id}/files/upload")
async def upload_device_transfer_file(
    request: Request,
    device_id: int,
    file: UploadFile = File(...),
    current_user: dict = Depends(require_roles("admin", "technician")),
    db: Session = Depends(get_db),
):
    """Upload a file into a device's strictly isolated per-PC transfer folder."""
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    if not file or not file.filename:
        raise HTTPException(status_code=400, detail="File is required")

    folder = get_device_transfer_folder(device)
    try:
        saved = await save_drop_upload_file(file, folder_name=folder)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        await file.close()

    if saved is None:
        raise HTTPException(status_code=400, detail="Uploaded file was empty")

    log_audit_event(
        db,
        "FILE_UPLOAD",
        user=current_user,
        request=request,
        device=device,
        resource_path=f"{folder}/{saved['filename']}",
        status="success",
        details={"file_size_bytes": saved["size_bytes"]},
    )
    return JSONResponse({"ok": True, "device_id": device.id, "folder": folder, "file": saved})


@app.get("/api/devices/{device_id}/files/{filename}")
def download_device_transfer_file(
    request: Request,
    device_id: int,
    filename: str,
    current_user: dict = Depends(require_roles("admin", "technician")),
    db: Session = Depends(get_db),
):
    """Download a file strictly inside the device's per-PC transfer folder."""
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    folder = get_device_transfer_folder(device)
    target = resolve_dropbox_file(folder, filename)
    if target is None:
        raise HTTPException(status_code=404, detail="File not found")

    size_bytes = target.stat().st_size
    log_audit_event(
        db,
        "FILE_DOWNLOAD",
        user=current_user,
        request=request,
        device=device,
        resource_path=f"{folder}/{target.name}",
        status="success",
        details={"file_size_bytes": size_bytes},
    )
    return FileResponse(target, filename=target.name)


@app.delete("/api/devices/{device_id}/files/{filename}")
def delete_device_transfer_file(
    request: Request,
    device_id: int,
    filename: str,
    current_user: dict = Depends(require_roles("admin", "technician")),
    db: Session = Depends(get_db),
):
    """Delete a file strictly inside the device's per-PC transfer folder."""
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    folder = get_device_transfer_folder(device)
    target = resolve_dropbox_file(folder, filename)
    if target is None:
        raise HTTPException(status_code=404, detail="File not found")

    size_bytes = target.stat().st_size
    target.unlink()
    log_audit_event(
        db,
        "FILE_DELETE",
        user=current_user,
        request=request,
        device=device,
        resource_path=f"{folder}/{target.name}",
        status="success",
        details={"file_size_bytes": size_bytes},
    )
    return JSONResponse({"ok": True, "deleted": target.name})
