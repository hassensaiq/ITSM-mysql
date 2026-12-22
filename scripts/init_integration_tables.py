"""Idempotent table creation script for Tier 1 Zabbix & Diagnostic Snapshot tables.

Supports both MySQL/MariaDB and SQLite via safe CREATE TABLE IF NOT EXISTS DDL
and SQLAlchemy's dialect-agnostic ensure_schema().

Usage:
    python scripts/init_integration_tables.py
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


MYSQL_DDL = [
    """
    CREATE TABLE IF NOT EXISTS ticket_external_events (
        id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
        ticket_id INT NOT NULL,
        source VARCHAR(40) NOT NULL DEFAULT 'zabbix',
        external_event_id VARCHAR(120) NOT NULL,
        trigger_id VARCHAR(120) NULL,
        severity VARCHAR(40) NULL,
        event_status VARCHAR(20) NOT NULL DEFAULT 'PROBLEM',
        last_payload JSON NULL,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        INDEX ix_ticket_external_events_ticket_id (ticket_id),
        INDEX ix_ticket_external_events_external_event_id (external_event_id),
        INDEX ix_ticket_external_events_trigger_id (trigger_id),
        UNIQUE KEY uq_external_event_source_id (source, external_event_id),
        CONSTRAINT fk_ext_events_ticket_id FOREIGN KEY (ticket_id) REFERENCES tickets(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS ticket_diagnostic_snapshots (
        id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
        ticket_id INT NOT NULL,
        device_id INT NULL,
        captured_by VARCHAR(40) NOT NULL DEFAULT 'agent_auto',
        status VARCHAR(20) NOT NULL DEFAULT 'pending',
        cpu_percent FLOAT NULL,
        ram_used_pct FLOAT NULL,
        disk_free_gb FLOAT NULL,
        uptime_seconds INT NULL,
        ip_address VARCHAR(45) NULL,
        vlan_id INT NULL,
        raw_snapshot JSON NULL,
        created_at DATETIME NOT NULL,
        INDEX ix_ticket_diagnostic_snapshots_ticket_id (ticket_id),
        INDEX ix_ticket_diagnostic_snapshots_device_id (device_id),
        INDEX ix_ticket_diagnostic_snapshots_created_at (created_at),
        CONSTRAINT fk_diag_snapshots_ticket_id FOREIGN KEY (ticket_id) REFERENCES tickets(id) ON DELETE CASCADE,
        CONSTRAINT fk_diag_snapshots_device_id FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE SET NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
]

SQLITE_DDL = [
    """
    CREATE TABLE IF NOT EXISTS ticket_external_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
        source VARCHAR(40) NOT NULL DEFAULT 'zabbix',
        external_event_id VARCHAR(120) NOT NULL,
        trigger_id VARCHAR(120),
        severity VARCHAR(40),
        event_status VARCHAR(20) NOT NULL DEFAULT 'PROBLEM',
        last_payload JSON,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        CONSTRAINT uq_external_event_source_id UNIQUE (source, external_event_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ticket_diagnostic_snapshots (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
        device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
        captured_by VARCHAR(40) NOT NULL DEFAULT 'agent_auto',
        status VARCHAR(20) NOT NULL DEFAULT 'pending',
        cpu_percent FLOAT,
        ram_used_pct FLOAT,
        disk_free_gb FLOAT,
        uptime_seconds INTEGER,
        ip_address VARCHAR(45),
        vlan_id INTEGER,
        raw_snapshot JSON,
        created_at DATETIME NOT NULL
    )
    """,
]


def init_integration_tables(target_engine: Optional[Engine] = None, db_url: Optional[str] = None) -> None:
    eng = target_engine or engine
    url = db_url or DATABASE_URL
    ensure_schema(eng)
    ddl_list = MYSQL_DDL if is_mysql_url(url) else SQLITE_DDL
    with eng.begin() as conn:
        for stmt in ddl_list:
            conn.execute(text(stmt))


if __name__ == "__main__":
    init_integration_tables()
    print("Integration tables ensured: ticket_external_events, ticket_diagnostic_snapshots")
