"""Optional local Ollama ticket summarization API route."""

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.security import require_roles
from app.database import get_db
from app.models import Ticket, TicketDiagnosticSnapshot
from app.services.local_ai import summarize_ticket_with_local_ai

router = APIRouter(prefix="/api", tags=["ai"])


@router.post("/tickets/{ticket_id}/summarize")
def summarize_ticket(
    ticket_id: int,
    _user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician")),
    db: Session = Depends(get_db),
):
    """Return a local Ollama ticket summary + suggested KB draft when LOCAL_AI_ENABLED=true."""
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    latest_snap = (
        db.query(TicketDiagnosticSnapshot)
        .filter(TicketDiagnosticSnapshot.ticket_id == ticket_id)
        .order_by(TicketDiagnosticSnapshot.created_at.desc(), TicketDiagnosticSnapshot.id.desc())
        .first()
    )
    return summarize_ticket_with_local_ai(ticket, latest_snap)
