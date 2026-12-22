"""Idempotent schema migration script for Tier 3 Automated Remediation Playbooks.

Creates `ticket_remediation_runs` via safe CREATE TABLE IF NOT EXISTS DDL
on both MySQL/MariaDB and SQLite.

Usage:
    python scripts/init_tier3_remediation_tables.py
"""

from pathlib import Path
import sys
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sqlalchemy import text
from sqlalchemy.engine import Engine

import app.models  # noqa: F401
from app.database import DATABASE_URL, engine, ensure_schema, is_mysql_url


MYSQL_REMEDIATION_DDL = """
CREATE TABLE IF NOT EXISTS ticket_remediation_runs (
    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    ticket_id INT NOT NULL,
    device_id INT NULL,
    requested_by_user_id INT NULL,
    requested_by_username VARCHAR(128) NOT NULL,
    playbook_key VARCHAR(64) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    output_summary TEXT NULL,
    exit_code INT NULL,
    duration_ms INT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at DATETIME NULL,
    INDEX ix_ticket_remediation_runs_ticket_id (ticket_id),
    INDEX ix_ticket_remediation_runs_device_id (device_id),
    INDEX ix_ticket_remediation_runs_requested_by_user_id (requested_by_user_id),
    INDEX ix_ticket_remediation_runs_playbook_key (playbook_key),
    INDEX ix_ticket_remediation_runs_created_at (created_at),
    CONSTRAINT fk_remediation_ticket_id FOREIGN KEY (ticket_id) REFERENCES tickets(id) ON DELETE CASCADE,
    CONSTRAINT fk_remediation_device_id FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE SET NULL,
    CONSTRAINT fk_remediation_user_id FOREIGN KEY (requested_by_user_id) REFERENCES staff_users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
"""

SQLITE_REMEDIATION_DDL = """
CREATE TABLE IF NOT EXISTS ticket_remediation_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    requested_by_user_id INTEGER REFERENCES staff_users.id ON DELETE SET NULL,
    requested_by_username VARCHAR(128) NOT NULL,
    playbook_key VARCHAR(64) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    output_summary TEXT,
    exit_code INTEGER,
    duration_ms INTEGER,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at DATETIME
)
"""
# Fix SQLite FK syntax cleanly (staff_users(id) not staff_users.id)
SQLITE_REMEDIATION_DDL = SQLITE_REMEDIATION_DDL.replace("staff_users.id", "staff_users(id)")


def init_tier3_remediation_tables(
    target_engine: Optional[Engine] = None, db_url: Optional[str] = None
) -> None:
    eng = target_engine or engine
    url = db_url or DATABASE_URL
    ensure_schema(eng)
    ddl = MYSQL_REMEDIATION_DDL if is_mysql_url(url) else SQLITE_REMEDIATION_DDL
    with eng.begin() as conn:
        conn.execute(text(ddl))


if __name__ == "__main__":
    init_tier3_remediation_tables()
    print("Tier 3 remediation schema ensured: ticket_remediation_runs")
