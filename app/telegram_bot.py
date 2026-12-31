"""Two-way Telegram Bot integration for Halah Hospital ITSM-MySQL.

Uses outbound Telegram Bot API long-polling (`getUpdates`) so it works on any
internal LAN PC with zero inbound firewall ports, domains, or HTTPS webhooks.

Supported commands:
  - /ticket <description> (or photo with caption `/ticket ...`): creates a real TCK-XXXX ticket
  - /tickets or /open (IT Chat only): lists active Open / In Progress tickets with SLA timers
  - /progress <TCK-XXXX> [note] (IT Chat only): moves ticket to In Progress
  - /resolve <TCK-XXXX> [note] (IT Chat only): marks ticket Resolved
  - /status (IT Chat only): live fleet health, offline devices & low-toner summary
  - /start or /help: displays commands and echoes the chat's numeric Chat / Group ID
"""

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Dict, List, Optional, Tuple
import urllib.error
import urllib.request
import uuid

from sqlalchemy.orm import Session, joinedload

from app.database import DATA_DIR, SessionLocal
from app.models import AppSetting, Device, Ticket
from app.notifications import send_telegram
from app.security import decrypt_secret

UPLOADS_DIR = DATA_DIR / "uploads"
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
MAX_TG_PHOTO_BYTES = 8 * 1024 * 1024

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_TICKET_CODE_RE = re.compile(r"\b(TCK-\d+)\b", re.I)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _tg_api_call(bot_token: str, method: str, params: Optional[dict] = None, timeout: float = 35.0) -> Optional[dict]:
    url = f"https://api.telegram.org/bot{bot_token.strip()}/{method}"
    body = json.dumps(params or {}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": "HalahHospital-ITSM-Bot/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))
    except Exception:
        return None


def _download_tg_photo(bot_token: str, file_id: str) -> Optional[str]:
    info = _tg_api_call(bot_token, "getFile", {"file_id": file_id}, timeout=12.0)
    if not info or not info.get("ok"):
        return None
    file_path = (info.get("result") or {}).get("file_path")
    if not file_path:
        return None
    ext = Path(file_path).suffix.lower()
    if ext not in (".jpg", ".jpeg", ".png", ".webp", ".gif"):
        ext = ".jpg"
    dl_url = f"https://api.telegram.org/file/bot{bot_token.strip()}/{file_path}"
    try:
        with urllib.request.urlopen(dl_url, timeout=15.0) as resp:
            raw = resp.read(MAX_TG_PHOTO_BYTES + 1)
            if 0 < len(raw) <= MAX_TG_PHOTO_BYTES:
                fname = f"tck_tg_{uuid.uuid4().hex[:10]}{ext}"
                (UPLOADS_DIR / fname).write_bytes(raw)
                return fname
    except Exception:
        return None
    return None


def _next_ticket_code(db: Session) -> str:
    last = db.query(Ticket).order_by(Ticket.id.desc()).first()
    next_num = 1001 if not last else 1000 + last.id + 1
    while db.query(Ticket).filter(Ticket.ticket_code == f"TCK-{next_num}").first():
        next_num += 1
    return f"TCK-{next_num}"


def _infer_priority_and_category(text: str) -> Tuple[str, str]:
    low = text.lower()
    if any(k in low for k in ("urgent", "critical", "emergency", "down", "عاجل", "طارئ", "متوقف")):
        priority = "Urgent"
    elif any(k in low for k in ("high", "important", "مهم", "مرتفع")):
        priority = "High"
    elif any(k in low for k in ("low", "minor", "بسيط")):
        priority = "Low"
    else:
        priority = "Medium"

    if any(k in low for k in ("print", "toner", "xerox", "laserjet", "scanner", "طابع", "حبر")):
        category = "Printer / Peripheral"
    elif any(k in low for k in ("net", "wifi", "internet", "vpn", "vlan", "switch", "lan", "شبك", "انترنت", "إنترنت")):
        category = "Network / Internet"
    elif any(k in low for k in ("login", "password", "account", "email", "outlook", "access", "دخول", "كلمة المرور", "حساب")):
        category = "Software / Login Access"
    elif any(k in low for k in ("slow", "freeze", "screen", "pc", "disk", "ram", "mouse", "keyboard", "بطيء", "جهاز", "شاشة")):
        category = "PC Slow / Hardware"
    else:
        category = "Other"

    return priority, category


def _match_device_from_text(db: Session, text: str) -> Optional[Device]:
    # 1. Exact IPv4 match in text
    ip_m = _IP_RE.search(text)
    if ip_m:
        dev = (
            db.query(Device)
            .options(joinedload(Device.vlan))
            .filter(Device.ip_address == ip_m.group(0))
            .first()
        )
        if dev:
            return dev

    # 2. Match any known non-generic hostname token mentioned in text
    tokens = {tok.lower() for tok in re.findall(r"[A-Za-z0-9_-]{3,40}", text)}
    if tokens:
        for dev in db.query(Device).options(joinedload(Device.vlan)).all():
            short = (dev.hostname or "").split(".")[0].lower()
            if short and len(short) >= 3 and not short.startswith("host-") and short in tokens:
                return dev
    return None


def _is_authorized_it_chat(chat_id: str, settings: Dict[str, str]) -> bool:
    configured = (settings.get("notify_telegram_chat_id") or "").strip()
    if not configured:
        return False
    allowed = {c.strip() for c in configured.replace(";", ",").split(",") if c.strip()}
    return str(chat_id).strip() in allowed


def process_telegram_message(
    db: Session,
    settings: Dict[str, str],
    message: dict,
    bot_token: Optional[str] = None,
    server_url_base: str = "http://localhost:8008",
) -> Tuple[Optional[str], Optional[Tuple[str, str]]]:
    """Process a single incoming Telegram message dict.

    Returns `(reply_text_for_sender, optional_forward_alert_for_it_chat)`.
    Pure DB logic (except optional photo download if `bot_token` is supplied),
    making it easy to unit test cleanly.
    """
    chat = message.get("chat") or {}
    chat_id = str(chat.get("id", "")).strip()
    if not chat_id:
        return None, None

    sender = message.get("from") or {}
    first = (sender.get("first_name") or "").strip()
    last = (sender.get("last_name") or "").strip()
    tg_user = (sender.get("username") or "").strip()
    sender_name = f"{first} {last}".strip() or (f"@{tg_user}" if tg_user else "Telegram User")
    if tg_user and tg_user.lower() not in sender_name.lower():
        sender_display = f"{sender_name} (@{tg_user})"
    else:
        sender_display = sender_name

    raw_text = (message.get("text") or message.get("caption") or "").strip()
    if not raw_text:
        return None, None

    # Normalize commands with optional @BotUsername suffix (e.g. /ticket@mybot)
    parts = raw_text.split(None, 1)
    cmd_token = parts[0].split("@")[0].lower()
    arg_text = parts[1].strip() if len(parts) > 1 else ""
    is_it_chat = _is_authorized_it_chat(chat_id, settings)

    # /start or /help
    if cmd_token in ("/start", "/help"):
        help_lines = [
            "Halah Hospital — IT Support Bot",
            f"Your Chat / Group ID: {chat_id}",
            "",
            "Commands:",
            "• /ticket <describe issue> — Create a new IT support ticket (you can also send a photo with caption /ticket ...)",
        ]
        if is_it_chat:
            help_lines.extend([
                "• /tickets — List Open & In Progress tickets",
                "• /progress TCK-1001 [note] — Mark ticket In Progress",
                "• /resolve TCK-1001 [note] — Mark ticket Resolved",
                "• /status — Live fleet health summary",
            ])
        else:
            help_lines.append("")
            help_lines.append("Tip: Paste the Chat ID above into Halah Hospital ITSM Settings -> Telegram Bot to enable IT alerts & admin commands.")
        return "\n".join(help_lines), None

    # /ticket — Create a new Ticket directly from Telegram!
    if cmd_token in ("/ticket", "/newticket", "/issue"):
        allow_public = (settings.get("telegram_allow_public_tickets") or "true").lower() == "true"
        if not is_it_chat and not allow_public:
            return "Only the configured IT Telegram group/chat is permitted to create tickets.", None

        if not arg_text:
            return (
                "Please include the problem description after /ticket.\n"
                "Example:\n/ticket Printer 192.168.10.103 has paper jam in Reception"
            ), None

        # Download attached screenshot photo if present
        attachment_file: Optional[str] = None
        photos = message.get("photo")
        if bot_token and isinstance(photos, list) and photos:
            best_photo = photos[-1]
            fid = best_photo.get("file_id")
            if fid:
                attachment_file = _download_tg_photo(bot_token, fid)

        dev = _match_device_from_text(db, arg_text)
        priority, category = _infer_priority_and_category(arg_text)
        first_line = next((ln.strip() for ln in arg_text.splitlines() if ln.strip()), arg_text)
        subject = first_line[:105] + ("..." if len(first_line) > 105 else "")

        vlan_label = f"VLAN {dev.vlan.vlan_id} - {dev.vlan.name}" if (dev and dev.vlan) else None
        ip_m = _IP_RE.search(arg_text)
        ticket = Ticket(
            ticket_code=_next_ticket_code(db),
            device_id=dev.id if dev else None,
            device_name=dev.hostname if dev else None,
            ip_address=dev.ip_address if dev else (ip_m.group(0) if ip_m else None),
            vlan_label=vlan_label,
            hardware_specs=dev.hardware_summary if dev else None,
            title=subject,
            description=arg_text,
            requester=sender_display,
            department="Telegram",
            source="Telegram Bot",
            category=category,
            priority=priority,
            status="Open",
            attachment_filename=attachment_file,
        )
        ticket.append_activity(
            f"Submitted via Telegram Bot by {sender_display} ({priority} priority)"
            + (f" — linked to {dev.hostname} ({dev.ip_address})" if dev else "")
            + (" [Photo attached]" if attachment_file else ""),
            actor=sender_display,
        )
        db.add(ticket)
        db.commit()
        db.refresh(ticket)

        reply = (
            f"✅ Ticket Created: {ticket.ticket_code}\n"
            f"Priority: {ticket.priority} | Category: {ticket.category}\n"
            + (f"Linked Device: {dev.hostname} ({dev.ip_address})\n" if dev else "")
            + (f"Photo: Attached\n" if attachment_file else "")
            + f"Open: {server_url_base}/tickets"
        )

        forward = None
        if not is_it_chat and (settings.get("notify_telegram_chat_id") or "").strip():
            forward = (
                f"New Telegram Ticket: {ticket.ticket_code}",
                f"From: {sender_display}\nPriority: {ticket.priority} | {ticket.category}\n"
                + (f"Device: {dev.hostname} ({dev.ip_address})\n" if dev else "")
                + f"Issue: {arg_text}\nOpen: {server_url_base}/tickets",
            )
        return reply, forward

    # IT-only commands below
    if cmd_token in ("/tickets", "/open", "/progress", "/resolve", "/close", "/status"):
        if not is_it_chat:
            return f"🔒 This command is restricted to the configured IT Telegram chat. (Your Chat ID: {chat_id})", None

    if cmd_token in ("/tickets", "/open"):
        active = (
            db.query(Ticket)
            .filter(Ticket.status.in_(["Open", "Assigned", "In Progress"]))
            .order_by(Ticket.created_at.desc())
            .limit(12)
            .all()
        )
        if not active:
            return "✅ No active Open or In Progress tickets right now.", None
        lines = [f"📋 Active Support Tickets ({len(active)}):"]
        for t in active:
            dev_info = f" [{t.device_name or t.ip_address}]" if (t.device_name or t.ip_address) else ""
            lines.append(
                f"• {t.ticket_code} ({t.priority} | {t.status} | SLA: {t.sla_label}){dev_info}\n"
                f"  {t.title[:70]} — {t.requester or 'IT'}"
            )
        lines.append(f"\nTip: Reply `/resolve TCK-XXXX fixed` to close a ticket.")
        return "\n".join(lines), None

    if cmd_token in ("/progress", "/resolve", "/close"):
        m = _TICKET_CODE_RE.search(arg_text)
        if not m:
            return f"Specify a ticket ID, e.g.: `{cmd_token} TCK-1001 Replaced toner`", None
        code = m.group(1).upper()
        note = arg_text.replace(m.group(0), "", 1).strip()
        ticket = db.query(Ticket).filter(Ticket.ticket_code == code).first()
        if not ticket:
            return f"❌ Ticket {code} not found.", None

        new_status = "In Progress" if cmd_token == "/progress" else "Resolved"
        old_status = ticket.status
        ticket.status = new_status
        ticket.updated_at = _utcnow()
        if note:
            prev = (ticket.technician_notes or "").strip()
            ticket.technician_notes = f"{prev}\n[Telegram] {note}".strip()
        ticket.append_activity(
            f"Status changed from '{old_status}' to '{new_status}' via Telegram" + (f": {note}" if note else "."),
            actor=sender_display,
        )
        db.commit()
        return f"✅ {ticket.ticket_code} updated to {new_status}." + (f"\nNote saved: {note}" if note else ""), None

    if cmd_token == "/status":
        devices = db.query(Device).all()
        total = len(devices)
        online = sum(1 for d in devices if d.status == "Online")
        offline = sum(1 for d in devices if d.status == "Offline")
        crit_off = [d for d in devices if d.status == "Offline" and d.device_type in ("Server", "Switch", "Router")]
        low_toner = [d for d in devices if d.low_toner_alert]
        low_disk = [d for d in devices if d.low_disk_alert]
        high_risk = [d for d in devices if d.security_risk == "High"]
        ssl_exp = [d for d in devices if d.ssl_expiring_alert]
        open_tkts = db.query(Ticket).filter(Ticket.status.in_(["Open", "Assigned", "In Progress"])).count()

        lines = [
            "📊 Halah Hospital IT Ops — Live Fleet Status",
            f"• Devices: {online}/{total} Online ({offline} Offline)",
            f"• Active Tickets: {open_tkts}",
            f"• Critical Offline (Server/Switch/Router): {len(crit_off)}",
            f"• Low Printer Toner (<=20%): {len(low_toner)}",
            f"• Low Disk (<15% free): {len(low_disk)}",
            f"• Security Risks (Telnet/FTP/Weak TLS): {len(high_risk)}",
            f"• SSL Certs Expiring/Expired (<=30d): {len(ssl_exp)}",
        ]
        if crit_off:
            lines.append("Offline infra: " + ", ".join(f"{d.hostname} ({d.ip_address})" for d in crit_off[:5]))
        if low_toner:
            lines.append("Low toner: " + ", ".join(f"{d.hostname} ({d.printer_toner_pct}%)" for d in low_toner[:5]))
        return "\n".join(lines), None

    return None, None


async def telegram_polling_loop(get_settings_fn, get_server_url_fn) -> None:
    """Background outbound long-polling loop for the two-way Telegram Support Bot."""
    offset = 0
    await asyncio.sleep(3)
    while True:
        try:
            db = SessionLocal()
            try:
                settings = get_settings_fn(db)
                enabled = (settings.get("telegram_bot_enabled") or "true").lower() == "true"
                token = decrypt_secret(settings.get("notify_telegram_token_enc")) or ""
            finally:
                db.close()

            if not enabled or not token:
                await asyncio.sleep(10)
                continue

            resp = await asyncio.to_thread(
                _tg_api_call,
                token,
                "getUpdates",
                {"offset": offset, "timeout": 20, "allowed_updates": ["message"]},
                28.0,
            )
            if not resp or not resp.get("ok"):
                await asyncio.sleep(8)
                continue

            updates = resp.get("result") or []
            if updates:
                server_base = get_server_url_fn()
                for upd in updates:
                    upd_id = upd.get("update_id")
                    if isinstance(upd_id, int):
                        offset = max(offset, upd_id + 1)
                    msg = upd.get("message")
                    if not isinstance(msg, dict):
                        continue
                    chat_id = str((msg.get("chat") or {}).get("id", "")).strip()
                    if not chat_id:
                        continue

                    db = SessionLocal()
                    try:
                        cur_settings = get_settings_fn(db)
                        reply_text, forward = await asyncio.to_thread(
                            process_telegram_message,
                            db,
                            cur_settings,
                            msg,
                            token,
                            server_base,
                        )
                    finally:
                        db.close()

                    if reply_text:
                        await asyncio.to_thread(
                            _tg_api_call,
                            token,
                            "sendMessage",
                            {"chat_id": chat_id, "text": reply_text},
                            10.0,
                        )
                    if forward:
                        it_chat = (cur_settings.get("notify_telegram_chat_id") or "").strip()
                        if it_chat:
                            await asyncio.to_thread(send_telegram, token, it_chat, forward[0], forward[1], "info")
        except asyncio.CancelledError:
            break
        except Exception:
            await asyncio.sleep(10)
