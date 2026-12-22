"""Idempotent schema migration script for Post-Launch Enhancements (XLA Ticket Feedback).

Creates `ticket_feedback` via safe CREATE TABLE IF NOT EXISTS DDL
on both MySQL/MariaDB and SQLite.

Usage:
    python scripts/init_post_launch_tables.py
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


MYSQL_FEEDBACK_DDL = """
CREATE TABLE IF NOT EXISTS ticket_feedback (
    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    ticket_id INT NOT NULL,
    rating TINYINT NOT NULL,
    comment TEXT NULL,
    submitted_by VARCHAR(128) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_ticket_feedback_ticket_id (ticket_id),
    INDEX ix_ticket_feedback_created_at (created_at),
    CONSTRAINT fk_ticket_feedback_ticket_id FOREIGN KEY (ticket_id) REFERENCES tickets(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
"""

SQLITE_FEEDBACK_DDL = """
CREATE TABLE IF NOT EXISTS ticket_feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL UNIQUE REFERENCES tickets(id) ON DELETE CASCADE,
    rating INTEGER NOT NULL,
    comment TEXT,
    submitted_by VARCHAR(128),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
)
"""


def init_post_launch_tables(
    target_engine: Optional[Engine] = None, db_url: Optional[str] = None
) -> None:
    eng = target_engine or engine
    url = db_url or DATABASE_URL
    ensure_schema(eng)
    ddl = MYSQL_FEEDBACK_DDL if is_mysql_url(url) else SQLITE_FEEDBACK_DDL
    with eng.begin() as conn:
        conn.execute(text(ddl))


if __name__ == "__main__":
    init_post_launch_tables()
    print("Post-launch schema ensured: ticket_feedback")
