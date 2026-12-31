"""External push alert dispatcher for Halah Hospital ITSM-MySQL (Telegram, Teams/Slack/Discord Webhooks, SMTP Email).

Zero third-party dependencies: uses Python stdlib `urllib.request` and `smtplib`.
Includes per-alert-key cooldown throttling so recurring background scans do not spam channels.
"""

from email.message import EmailMessage
import json
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

from app.security import decrypt_secret

# In-memory deduplication / cooldown tracker: {alert_key: last_sent_epoch}
_ALERT_COOLDOWN: Dict[str, float] = {}
_COOLDOWN_LOCK = threading.Lock()
DEFAULT_COOLDOWN_SECONDS = 3600  # 60 minutes per unique alert key


def _should_send(alert_key: Optional[str], cooldown_seconds: int = DEFAULT_COOLDOWN_SECONDS) -> bool:
    if not alert_key:
        return True
    now = time.time()
    with _COOLDOWN_LOCK:
        last = _ALERT_COOLDOWN.get(alert_key, 0.0)
        if now - last < cooldown_seconds:
            return False
        _ALERT_COOLDOWN[alert_key] = now
        # Prune stale keys periodically
        if len(_ALERT_COOLDOWN) > 500:
            cutoff = now - max(cooldown_seconds, 3600)
            for k in [k for k, ts in _ALERT_COOLDOWN.items() if ts < cutoff]:
                _ALERT_COOLDOWN.pop(k, None)
        return True


def _post_json(url: str, payload: dict, timeout: float = 8.0) -> Tuple[bool, str]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "HalahHospital-ITSM-Alerts/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = getattr(resp, "status", 200)
            return (200 <= code < 300), f"HTTP {code}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:
        return False, str(exc)


def send_telegram(bot_token: str, chat_id: str, title: str, message: str, severity: str = "warning") -> Tuple[bool, str]:
    icon = {"critical": "🔴", "warning": "🟡", "info": "🔵", "ok": "🟢"}.get(severity, "🔔")
    text = f"{icon} Halah Hospital ITSM Alert — {title}\n\n{message}"
    url = f"https://api.telegram.org/bot{bot_token.strip()}/sendMessage"
    return _post_json(url, {"chat_id": chat_id.strip(), "text": text})


def send_webhook(webhook_url: str, title: str, message: str, severity: str = "warning") -> Tuple[bool, str]:
    url = webhook_url.strip()
    lower = url.lower()
    color_hex = {"critical": "DC2626", "warning": "F59E0B", "info": "2563EB", "ok": "059669"}.get(severity, "2563EB")

    if "discord.com/api/webhooks" in lower or "discordapp.com/api/webhooks" in lower:
        payload = {
            "username": "Halah Hospital ITSM",
            "embeds": [
                {
                    "title": f"[{severity.upper()}] {title}",
                    "description": message,
                    "color": int(color_hex, 16),
                }
            ],
        }
    elif "office.com" in lower or "webhook.office" in lower or "powerplatform.com" in lower or "logic.azure.com" in lower:
        # Microsoft Teams MessageCard / Power Automate compatible payload
        payload = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": color_hex,
            "summary": f"Halah Hospital ITSM: {title}",
            "title": f"[{severity.upper()}] {title}",
            "text": message,
        }
    else:
        # Slack / generic JSON webhook
        payload = {
            "text": f"*[Halah Hospital ITSM {severity.upper()}] {title}*\n{message}",
            "title": title,
            "message": message,
            "severity": severity,
        }
    return _post_json(url, payload)


def send_smtp_email(
    host: str,
    port: int,
    username: str,
    password: str,
    from_addr: str,
    to_addrs: str,
    use_tls: bool,
    title: str,
    message: str,
    severity: str = "warning",
) -> Tuple[bool, str]:
    recipients = [r.strip() for r in to_addrs.replace(";", ",").split(",") if r.strip()]
    if not recipients:
        return False, "No recipient email addresses configured."

    msg = EmailMessage()
    msg["Subject"] = f"[Halah Hospital ITSM {severity.upper()}] {title}"
    msg["From"] = from_addr.strip() or username.strip() or "nettrack@localhost"
    msg["To"] = ", ".join(recipients)
    msg.set_content(f"Halah Hospital ITSM-MySQL Alert\n\nSeverity: {severity.upper()}\nEvent: {title}\n\n{message}\n")

    try:
        if port == 465:
            ctx = ssl.create_default_context()
            with smtplib.SMTP_SSL(host.strip(), port, timeout=10, context=ctx) as server:
                if username.strip() and password:
                    server.login(username.strip(), password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host.strip(), port, timeout=10) as server:
                server.ehlo()
                if use_tls:
                    ctx = ssl.create_default_context()
                    server.starttls(context=ctx)
                    server.ehlo()
                if username.strip() and password:
                    server.login(username.strip(), password)
                server.send_message(msg)
        return True, f"Sent to {len(recipients)} recipient(s)"
    except Exception as exc:
        return False, str(exc)


def dispatch_alert_sync(
    settings: Dict[str, str],
    title: str,
    message: str,
    severity: str = "warning",
    alert_key: Optional[str] = None,
    bypass_cooldown: bool = False,
) -> List[Tuple[str, bool, str]]:
    """Send an alert across every configured channel (Telegram, Webhook, SMTP Email)."""
    if not bypass_cooldown and not _should_send(alert_key):
        return []

    results: List[Tuple[str, bool, str]] = []

    # 1. Webhook (Teams / Slack / Discord / Generic)
    webhook_url = (settings.get("notify_webhook_url") or "").strip()
    if webhook_url:
        ok, detail = send_webhook(webhook_url, title, message, severity)
        results.append(("Webhook", ok, detail))

    # 2. Telegram Bot
    tg_token = decrypt_secret(settings.get("notify_telegram_token_enc")) or ""
    tg_chat = (settings.get("notify_telegram_chat_id") or "").strip()
    if tg_token and tg_chat:
        ok, detail = send_telegram(tg_token, tg_chat, title, message, severity)
        results.append(("Telegram", ok, detail))

    # 3. SMTP Email
    smtp_host = (settings.get("notify_smtp_host") or "").strip()
    smtp_to = (settings.get("notify_smtp_to") or "").strip()
    if smtp_host and smtp_to:
        try:
            smtp_port = int(settings.get("notify_smtp_port") or "587")
        except ValueError:
            smtp_port = 587
        smtp_user = (settings.get("notify_smtp_user") or "").strip()
        smtp_pass = decrypt_secret(settings.get("notify_smtp_pass_enc")) or ""
        smtp_from = (settings.get("notify_smtp_from") or "").strip()
        use_tls = (settings.get("notify_smtp_tls") or "true").lower() == "true"
        ok, detail = send_smtp_email(
            host=smtp_host,
            port=smtp_port,
            username=smtp_user,
            password=smtp_pass,
            from_addr=smtp_from,
            to_addrs=smtp_to,
            use_tls=use_tls,
            title=title,
            message=message,
            severity=severity,
        )
        results.append(("SMTP Email", ok, detail))

    return results


def has_any_channel_configured(settings: Dict[str, str]) -> bool:
    if (settings.get("notify_webhook_url") or "").strip():
        return True
    if (settings.get("notify_telegram_token_enc") or "").strip() and (settings.get("notify_telegram_chat_id") or "").strip():
        return True
    if (settings.get("notify_smtp_host") or "").strip() and (settings.get("notify_smtp_to") or "").strip():
        return True
    return False


def fire_alert_background(
    settings: Dict[str, str],
    title: str,
    message: str,
    severity: str = "warning",
    alert_key: Optional[str] = None,
) -> None:
    """Non-blocking alert dispatch on a daemon thread so web requests never block."""
    if not has_any_channel_configured(settings):
        return
    # Snapshot settings dict so background thread doesn't touch DB session
    snap = dict(settings)
    t = threading.Thread(
        target=dispatch_alert_sync,
        args=(snap, title, message, severity, alert_key, False),
        daemon=True,
    )
    t.start()
