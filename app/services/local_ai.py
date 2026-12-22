"""Private, offline-capable local Ollama summarization service (off by default).

Never sends ticket or diagnostic data to external cloud APIs.
Controlled strictly via environment variables:
  - LOCAL_AI_ENABLED (default: false)
  - LOCAL_AI_URL     (default: http://localhost:11434)
  - LOCAL_AI_MODEL   (default: llama3.2)
"""

import json
import os
from typing import Any, Dict, Optional
import urllib.error
import urllib.request

from app.models import Ticket, TicketDiagnosticSnapshot


def is_local_ai_enabled() -> bool:
    return os.getenv("LOCAL_AI_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")


def get_local_ai_config() -> Dict[str, str]:
    return {
        "url": (os.getenv("LOCAL_AI_URL", "http://localhost:11434") or "http://localhost:11434").strip().rstrip("/"),
        "model": (os.getenv("LOCAL_AI_MODEL", "llama3.2") or "llama3.2").strip(),
    }


def _build_prompt(ticket: Ticket, snapshot: Optional[TicketDiagnosticSnapshot]) -> str:
    comments = []
    for entry in (ticket.activity_entries or [])[:10]:
        comments.append(f"- [{entry.get('ts', '')}] {entry.get('actor', '')}: {entry.get('action', '')}")
    if ticket.technician_notes:
        comments.append(f"- Technician Notes: {ticket.technician_notes}")

    snap_summary = "No diagnostic snapshot available."
    if snapshot is not None:
        snap_summary = (
            f"Status={snapshot.status}, CPU={snapshot.cpu_percent}%, "
            f"RAM={snapshot.ram_used_pct}%, DiskFreeGB={snapshot.disk_free_gb}, "
            f"UptimeSec={snapshot.uptime_seconds}, IP={snapshot.ip_address}"
        )

    return (
        "You are an internal IT Service Desk assistant. Summarize this ticket concisely in 3-4 bullet points "
        "and provide a brief suggested Knowledge Base (KB) article draft (Title, Symptoms, Resolution Steps).\n\n"
        f"Ticket: {ticket.ticket_code} | Priority: {ticket.priority} | Status: {ticket.status}\n"
        f"Title: {ticket.title}\n"
        f"Device: {ticket.device_name or 'N/A'} ({ticket.ip_address or 'N/A'})\n"
        f"Description:\n{ticket.description or 'None'}\n\n"
        f"Activity & Notes:\n" + ("\n".join(comments) if comments else "None") + "\n\n"
        f"Latest Diagnostic Snapshot:\n{snap_summary}\n"
    )


def summarize_ticket_with_local_ai(
    ticket: Ticket,
    snapshot: Optional[TicketDiagnosticSnapshot] = None,
) -> Dict[str, Any]:
    """Summarize a ticket via the configured local Ollama instance, or return disabled message."""
    if not is_local_ai_enabled():
        return {
            "enabled": False,
            "summary": None,
            "message": "Local AI is disabled. Enable LOCAL_AI_ENABLED=true with Ollama to use.",
        }

    cfg = get_local_ai_config()
    endpoint = f"{cfg['url']}/api/generate"
    prompt = _build_prompt(ticket, snapshot)
    body = json.dumps(
        {
            "model": cfg["model"],
            "prompt": prompt,
            "stream": False,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json; charset=utf-8"},
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
        parsed = json.loads(raw)
        text = str(parsed.get("response") or "").strip()
        return {
            "enabled": True,
            "model": cfg["model"],
            "summary": text or None,
            "suggested_kb_draft": text or None,
            "message": "Generated via local Ollama instance.",
        }
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return {
            "enabled": True,
            "model": cfg["model"],
            "summary": None,
            "suggested_kb_draft": None,
            "message": f"Local Ollama unavailable at {cfg['url']}: {exc}",
        }
