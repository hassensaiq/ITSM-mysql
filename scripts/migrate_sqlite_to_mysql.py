"""One-time SQLite -> MySQL/MariaDB migration script for NetTrack ITSM.

Copies all 9 NetTrack tables from a SQLite database (default: data/nettrack.db)
into a target MySQL/MariaDB database in strict foreign-key dependency order,
preserving all primary keys and encrypted Vault ciphertexts WITHOUT modifying
or touching `.fernet.key`.

Usage:
    python scripts/migrate_sqlite_to_mysql.py --sqlite data/nettrack.db --mysql "mysql+pymysql://user:pass@localhost:3306/nettrack?charset=utf8mb4"
    # Or using DATABASE_URL from .env:
    python scripts/migrate_sqlite_to_mysql.py --sqlite data/nettrack.db
"""

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import sys
from typing import Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sqlalchemy import inspect, select, text

# Ensure all ORM models are registered on Base.metadata
import app.models  # noqa: F401
from app.database import (
    Base,
    DATA_DIR,
    DATABASE_URL,
    build_engine,
    ensure_schema,
    is_mysql_url,
    mask_database_url,
)

# Strict foreign-key dependency order covering all 15 NetTrack tables
MIGRATION_TABLE_ORDER: List[str] = [
    "app_settings",
    "staff_users",
    "kb_articles",
    "team_members",
    "vlans",
    "ip_addresses",
    "devices",
    "ip_phones",
    "tickets",
    "device_events",
    "ticket_external_events",
    "ticket_diagnostic_snapshots",
    "ticket_remediation_runs",
    "ticket_feedback",
    "security_audit_logs",
]


def _normalize_row_for_target(row_dict: dict, target_is_mysql: bool) -> dict:
    """Normalize SQLite datetime values to naive UTC for MySQL DATETIME columns."""
    out = dict(row_dict)
    if target_is_mysql:
        for k, v in list(out.items()):
            if isinstance(v, datetime) and v.tzinfo is not None:
                out[k] = v.astimezone(timezone.utc).replace(tzinfo=None)
    return out


def migrate_sqlite_to_target(
    sqlite_path: Path,
    target_url: str,
    truncate: bool = False,
    batch_size: int = 250,
) -> Dict[str, int]:
    """Copy all 15 NetTrack tables from SQLite into the target database in FK order.

    Never reads, modifies, or deletes `.fernet.key`.
    """
    src_path = Path(sqlite_path).resolve()
    if not src_path.is_file():
        raise FileNotFoundError(f"Source SQLite database not found: {src_path}")

    src_url = f"sqlite:///{src_path.as_posix()}"
    src_engine = build_engine(src_url)
    dst_engine = build_engine(target_url)
    target_is_mysql = is_mysql_url(target_url)

    try:
        # Ensure all 15 target tables & latest columns exist
        ensure_schema(dst_engine)

        src_insp = inspect(src_engine)
        migrated_counts: Dict[str, int] = {}

        with dst_engine.begin() as dst_conn:
            if truncate:
                if target_is_mysql:
                    dst_conn.execute(text("SET FOREIGN_KEY_CHECKS=0"))
                for tbl_name in reversed(MIGRATION_TABLE_ORDER):
                    table = Base.metadata.tables[tbl_name]
                    dst_conn.execute(table.delete())
                if target_is_mysql:
                    dst_conn.execute(text("SET FOREIGN_KEY_CHECKS=1"))
            else:
                # Guard against accidentally duplicating into a non-empty target DB
                for tbl_name in MIGRATION_TABLE_ORDER:
                    table = Base.metadata.tables[tbl_name]
                    existing_cnt = int(
                        dst_conn.execute(
                            text(f"SELECT COUNT(*) FROM {dst_engine.dialect.identifier_preparer.quote(tbl_name)}")
                        ).scalar()
                        or 0
                    )
                    if existing_cnt > 0:
                        raise RuntimeError(
                            f"Target table '{tbl_name}' already contains {existing_cnt} row(s). "
                            "Pass --truncate to clear the target database before migrating."
                        )

            with src_engine.connect() as src_conn:
                for tbl_name in MIGRATION_TABLE_ORDER:
                    table = Base.metadata.tables[tbl_name]
                    if not src_insp.has_table(tbl_name):
                        migrated_counts[tbl_name] = 0
                        continue

                    src_cols = {c["name"] for c in src_insp.get_columns(tbl_name)}
                    common_cols = [col for col in table.columns if col.name in src_cols]
                    rows = src_conn.execute(select(*common_cols)).mappings().all()

                    if not rows:
                        migrated_counts[tbl_name] = 0
                        continue

                    payload = [_normalize_row_for_target(dict(r), target_is_mysql) for r in rows]
                    for start in range(0, len(payload), batch_size):
                        dst_conn.execute(table.insert(), payload[start : start + batch_size])

                    migrated_counts[tbl_name] = len(payload)

        # Sync MySQL AUTO_INCREMENT past MAX(id) after the data transaction commits
        # (MySQL ALTER TABLE performs an implicit commit, so run it post-transaction)
        if target_is_mysql:
            with dst_engine.begin() as ai_conn:
                for tbl_name in MIGRATION_TABLE_ORDER:
                    table = Base.metadata.tables[tbl_name]
                    if "id" in table.c and migrated_counts.get(tbl_name, 0) > 0:
                        q_tbl = dst_engine.dialect.identifier_preparer.quote(tbl_name)
                        max_id = ai_conn.execute(text(f"SELECT COALESCE(MAX(id), 0) FROM {q_tbl}")).scalar() or 0
                        ai_conn.execute(text(f"ALTER TABLE {q_tbl} AUTO_INCREMENT = {int(max_id) + 1}"))

        return migrated_counts
    finally:
        src_engine.dispose()
        dst_engine.dispose()


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Migrate NetTrack data from SQLite (data/nettrack.db) into MySQL/MariaDB in FK order."
    )
    parser.add_argument(
        "--sqlite",
        default=str(DATA_DIR / "nettrack.db"),
        help="Path to source SQLite database file (default: data/nettrack.db)",
    )
    parser.add_argument(
        "--mysql",
        default=os.getenv("MYSQL_DATABASE_URL") or (DATABASE_URL if is_mysql_url(DATABASE_URL) else ""),
        help="Target SQLAlchemy MySQL URL (defaults to DATABASE_URL from .env when set to MySQL)",
    )
    parser.add_argument(
        "--truncate",
        action="store_true",
        help="Delete existing rows in target MySQL tables before migrating",
    )
    return parser.parse_args(argv)


def main() -> None:
    args = parse_args()
    if not args.mysql or not args.mysql.strip():
        print(
            "[ERROR] Provide --mysql 'mysql+pymysql://user:pass@host:3306/nettrack?charset=utf8mb4' "
            "or set a MySQL DATABASE_URL in .env.",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"Source SQLite : {args.sqlite}")
    print(f"Target MySQL  : {mask_database_url(args.mysql)}")
    print("Fernet Vault  : .fernet.key will NOT be modified (keep the same .fernet.key alongside MySQL).")
    print("")

    counts = migrate_sqlite_to_target(
        sqlite_path=Path(args.sqlite),
        target_url=args.mysql.strip(),
        truncate=args.truncate,
    )
    total_rows = sum(counts.values())
    print("Migration completed successfully:")
    for tbl in MIGRATION_TABLE_ORDER:
        print(f"  - {tbl:16s}: {counts.get(tbl, 0)} row(s)")
    print(f"\nTotal migrated rows: {total_rows}")


if __name__ == "__main__":
    main()
