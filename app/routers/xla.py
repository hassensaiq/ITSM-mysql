"""Experience-Level Agreement (XLA) ticket feedback and analytics routes."""

from datetime import timedelta
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.core.security import SESSION_COOKIE_NAME, is_auth_active, require_roles, resolve_session_user
from app.database import get_db
from app.models import Ticket, TicketFeedback, utcnow
from app.schemas.xla import TicketFeedbackIn, TicketFeedbackOut, XLAAnalyticsOut

router = APIRouter(prefix="/api", tags=["xla"])


def compute_xla_summary(db: Session, window_days: int = 30) -> Dict[str, Any]:
    """Compute average rating, total responses, and 1-5 distribution over the last window_days."""
    cutoff = utcnow() - timedelta(days=window_days)
    rows = db.query(TicketFeedback).filter(TicketFeedback.created_at >= cutoff).all()
    dist = {str(i): 0 for i in range(1, 6)}
    total = 0
    rating_sum = 0
    for r in rows:
        val = int(r.rating or 0)
        if 1 <= val <= 5:
            dist[str(val)] += 1
            total += 1
            rating_sum += val
    avg = round(rating_sum / total, 2) if total > 0 else None
    return {
        "average_rating": avg,
        "total_responses": total,
        "distribution": dist,
        "window_days": window_days,
    }


@router.post("/tickets/{ticket_id}/feedback", response_model=TicketFeedbackOut)
def submit_ticket_feedback(
    request: Request,
    ticket_id: int,
    payload: TicketFeedbackIn,
    db: Session = Depends(get_db),
):
    """Submit or update 1-5 star XLA feedback once a ticket is Resolved or Closed."""
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    if (ticket.status or "").strip().lower() not in ("resolved", "closed"):
        raise HTTPException(
            status_code=400,
            detail="Feedback can only be submitted once a ticket is Resolved or Closed.",
        )

    actor_name = (payload.submitted_by or "").strip() or None
    if not actor_name and is_auth_active(db):
        sess = resolve_session_user(db, request.cookies.get(SESSION_COOKIE_NAME))
        if sess:
            actor_name = sess.get("full_name") or sess.get("username")
    if not actor_name:
        actor_name = ticket.requester or "Client User"

    clean_comment = (payload.comment or "").strip() or None

    existing = db.query(TicketFeedback).filter(TicketFeedback.ticket_id == ticket.id).first()
    if existing is not None:
        existing.rating = int(payload.rating)
        existing.comment = clean_comment
        existing.submitted_by = actor_name[:128]
        fb = existing
    else:
        fb = TicketFeedback(
            ticket_id=ticket.id,
            rating=int(payload.rating),
            comment=clean_comment,
            submitted_by=actor_name[:128],
        )
        db.add(fb)

    ticket.append_activity(
        f"XLA Feedback submitted: {payload.rating}/5 star(s)"
        + (f" — \"{clean_comment[:120]}\"" if clean_comment else ""),
        actor=actor_name[:128],
    )
    db.commit()
    db.refresh(fb)
    return TicketFeedbackOut.model_validate(fb)


@router.get("/analytics/xla", response_model=XLAAnalyticsOut)
def get_xla_analytics(
    _user: Dict[str, Any] = Depends(require_roles("admin", "manager")),
    db: Session = Depends(get_db),
):
    """Return 30-day XLA average rating, total responses, and 1-5 rating distribution."""
    return XLAAnalyticsOut(**compute_xla_summary(db, window_days=30))
