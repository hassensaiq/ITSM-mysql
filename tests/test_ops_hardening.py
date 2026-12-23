"""Tests for ops hardening fixes: log redaction, stale pending timeout, role normalization."""

from datetime import timedelta
import logging
import sys
from pathlib import Path
import warnings

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from cryptography.utils import CryptographyDeprecationWarning
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


@pytest.fixture()
def temp_db(tmp_path):
    from app.database import Base

    db_file = tmp_path / "ops_hardening.db"
    eng = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    LocalSession = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    db = LocalSession()
    try:
        yield eng, db
    finally:
        db.close()
        eng.dispose()


def test_log_redaction_filter_masks_query_tokens():
    from app.core.log_redact import SensitiveQueryLogFilter, redact_sensitive_text

    raw = "WebSocket /ws/remote/agent?hostname=B-REP1&ip=192.168.11.181&token=SUPERSECRET123"
    redacted = redact_sensitive_text(raw)
    assert "SUPERSECRET123" not in redacted
    assert "token=***REDACTED***" in redacted
    assert "hostname=B-REP1" in redacted

    filt = SensitiveQueryLogFilter()
    rec = logging.LogRecord(
        name="uvicorn.error",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "WebSocket %s" [accepted]',
        args=("192.168.11.181:52038", "/ws/remote/agent?token=ABC999&hostname=PC1"),
        exc_info=None,
    )
    assert filt.filter(rec) is True
    formatted = rec.getMessage()
    assert "ABC999" not in formatted
    assert "token=***REDACTED***" in formatted
    assert "hostname=PC1" in formatted


def test_ensure_schema_normalizes_mixed_case_staff_roles(temp_db):
    from app.database import ensure_schema
    from app.models import StaffUser

    eng, db = temp_db
    db.add_all([
        StaffUser(
            username="u_admin",
            full_name="Admin Mixed",
            role="Admin",
            password_hash="x",
            is_active=True,
        ),
        StaffUser(
            username="u_tech",
            full_name="Tech Mixed",
            role="Technician",
            password_hash="x",
            is_active=True,
        ),
    ])
    db.commit()

    ensure_schema(eng)
    db.expire_all()
    roles = {u.username: u.role for u in db.query(StaffUser).all()}
    assert roles == {"u_admin": "admin", "u_tech": "technician"}


def test_expire_stale_pending_snapshots_and_remediations(temp_db):
    from app.models import (
        SecurityAuditLog,
        Ticket,
        TicketDiagnosticSnapshot,
        TicketRemediationRun,
        utcnow,
    )
    from app.routers.integrations import expire_stale_pending_snapshots
    from app.routers.remediation import expire_stale_pending_remediations

    _eng, db = temp_db
    ticket = Ticket(
        ticket_code="TCK-OPS-TEST-9991",
        title="Stale pending test",
        requester="pytest",
        category="Other",
        priority="Low",
        status="Open",
    )
    db.add(ticket)
    db.flush()

    old_ts = utcnow() - timedelta(seconds=300)
    fresh_ts = utcnow()

    s_old = TicketDiagnosticSnapshot(ticket_id=ticket.id, status="pending", created_at=old_ts)
    s_fresh = TicketDiagnosticSnapshot(ticket_id=ticket.id, status="pending", created_at=fresh_ts)
    r_old = TicketRemediationRun(
        ticket_id=ticket.id,
        requested_by_username="pytest",
        playbook_key="flush_dns",
        status="pending",
        created_at=old_ts,
    )
    r_fresh = TicketRemediationRun(
        ticket_id=ticket.id,
        requested_by_username="pytest",
        playbook_key="flush_dns",
        status="pending",
        created_at=fresh_ts,
    )
    db.add_all([s_old, s_fresh, r_old, r_fresh])
    db.commit()
    r_old_id = r_old.id

    assert expire_stale_pending_snapshots(db, ticket_id=ticket.id, max_age_seconds=120) == 1
    assert expire_stale_pending_remediations(db, ticket_id=ticket.id, max_age_seconds=120) == 1

    db.expire_all()
    assert db.get(TicketDiagnosticSnapshot, s_old.id).status == "timeout"
    assert db.get(TicketDiagnosticSnapshot, s_fresh.id).status == "pending"
    assert db.get(TicketRemediationRun, r_old_id).status == "timeout"
    assert db.get(TicketRemediationRun, r_old_id).completed_at is not None
    assert db.get(TicketRemediationRun, r_fresh.id).status == "pending"

    audit = (
        db.query(SecurityAuditLog)
        .filter(
            SecurityAuditLog.action == "REMEDIATION_FAILED",
            SecurityAuditLog.actor_username == "pytest",
        )
        .all()
    )
    assert any(
        (a.details or {}).get("run_id") == r_old_id
        and (a.details or {}).get("reason") == "timeout"
        for a in audit
    )


def test_probe_tls_certificate_handles_unreachable_cleanly():
    from app.security_audit import probe_tls_certificate

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", CryptographyDeprecationWarning)
        res = probe_tls_certificate("127.0.0.1", port=1, timeout=0.2)
    assert res == {}
    assert not [w for w in caught if issubclass(w.category, CryptographyDeprecationWarning)]
