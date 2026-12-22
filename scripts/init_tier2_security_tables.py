"""Idempotent schema migration script for Tier 2 RBAC & Security Audit Logs.

Creates `security_audit_logs` via safe CREATE TABLE IF NOT EXISTS DDL
and ensures `staff_users.role` supports the 4 RBAC roles (`admin`, `manager`,
`technician`, `viewer`) on both MySQL/MariaDB and SQLite.

Usage:
    python scripts/init_tier2_security_tables.py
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


MYSQL_AUDIT_DDL = """
CREATE TABLE IF NOT EXISTS security_audit_logs (
    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    actor_user_id INT NULL,
    actor_username VARCHAR(128) NULL,
    actor_role VARCHAR(32) NULL,
    actor_ip VARCHAR(45) NULL,
    action VARCHAR(64) NOT NULL,
    target_device_id INT NULL,
    target_hostname VARCHAR(128) NULL,
    target_ip VARCHAR(45) NULL,
    resource_path VARCHAR(512) NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'success',
    details JSON NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX ix_security_audit_logs_actor_user_id (actor_user_id),
    INDEX ix_security_audit_logs_action (action),
    INDEX ix_security_audit_logs_target_device_id (target_device_id),
    INDEX ix_security_audit_logs_created_at (created_at),
    CONSTRAINT fk_audit_actor_user_id FOREIGN KEY (actor_user_id) REFERENCES staff_users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
"""

SQLITE_AUDIT_DDL = """
CREATE TABLE IF NOT EXISTS security_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id INTEGER REFERENCES staff_users(id) ON DELETE SET NULL,
    actor_username VARCHAR(128),
    actor_role VARCHAR(32),
    actor_ip VARCHAR(45),
    action VARCHAR(64) NOT NULL,
    target_device_id INTEGER,
    target_hostname VARCHAR(128),
    target_ip VARCHAR(45),
    resource_path VARCHAR(512),
    status VARCHAR(16) NOT NULL DEFAULT 'success',
    details JSON,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
)
"""


def init_tier2_security_tables(
    target_engine: Optional[Engine] = None, db_url: Optional[str] = None
) -> None:
    eng = target_engine or engine
    url = db_url or DATABASE_URL
    ensure_schema(eng)
    ddl = MYSQL_AUDIT_DDL if is_mysql_url(url) else SQLITE_AUDIT_DDL
    with eng.begin() as conn:
        conn.execute(text(ddl))


if __name__ == "__main__":
    init_tier2_security_tables()
    print("Tier 2 security schema ensured: staff_users.role + security_audit_logs")
