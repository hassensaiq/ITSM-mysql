import os
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import declarative_base, sessionmaker

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional fallback if dotenv not yet installed
    load_dotenv = None

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

# Load .env from project root without overriding explicit environment variables (e.g. pytest DATABASE_URL)
if load_dotenv is not None:
    env_file = BASE_DIR / ".env"
    if env_file.is_file():
        load_dotenv(env_file, override=False)

DEFAULT_DB_URL = f"sqlite:///{(DATA_DIR / 'nettrack.db').as_posix()}"


def is_sqlite_url(url: str) -> bool:
    return (url or "").strip().lower().startswith("sqlite")


def is_mysql_url(url: str) -> bool:
    low = (url or "").strip().lower()
    return low.startswith(("mysql://", "mysql+", "mariadb://", "mariadb+"))


def _ensure_mysql_utf8mb4(url: str) -> str:
    """Guarantee charset=utf8mb4 is present on MySQL/MariaDB SQLAlchemy URLs."""
    parts = urlsplit(url)
    query_pairs = dict(parse_qsl(parts.query, keep_blank_values=True))
    query_pairs.setdefault("charset", "utf8mb4")
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query_pairs), parts.fragment))


def mask_database_url(url: str) -> str:
    """Mask password in DATABASE_URL before displaying it in UI/logs."""
    if not url or is_sqlite_url(url):
        return url
    parts = urlsplit(url)
    if "@" not in parts.netloc:
        return url
    userinfo, hostpart = parts.netloc.rsplit("@", 1)
    if ":" in userinfo:
        user, _pwd = userinfo.split(":", 1)
        masked_netloc = f"{user}:***@{hostpart}"
    else:
        masked_netloc = parts.netloc
    return urlunsplit((parts.scheme, masked_netloc, parts.path, parts.query, parts.fragment))


_RAW_DB_URL = os.getenv("DATABASE_URL", DEFAULT_DB_URL).strip() or DEFAULT_DB_URL
DATABASE_URL = _ensure_mysql_utf8mb4(_RAW_DB_URL) if is_mysql_url(_RAW_DB_URL) else _RAW_DB_URL


def build_engine(url: str) -> Engine:
    """Build a SQLAlchemy engine tuned for either SQLite (WAL) or MySQL/MariaDB (utf8mb4 + pooling)."""
    if is_sqlite_url(url):
        eng = create_engine(url, connect_args={"check_same_thread": False}, future=True)

        @event.listens_for(eng, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=15000")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.close()

        return eng

    if is_mysql_url(url):
        eng = create_engine(
            _ensure_mysql_utf8mb4(url),
            connect_args={"charset": "utf8mb4"},
            pool_pre_ping=True,
            pool_recycle=1800,
            pool_size=10,
            max_overflow=20,
            future=True,
        )

        @event.listens_for(eng, "connect")
        def _set_mysql_utf8mb4(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci")
            except Exception:
                pass
            finally:
                cursor.close()

        return eng

    return create_engine(url, pool_pre_ping=True, future=True)


engine = build_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
Base = declarative_base()


def get_database_size_kb(target_engine: Optional[Engine] = None, db_url: Optional[str] = None) -> float:
    """Return active database size in KB for both MySQL/MariaDB (information_schema) and SQLite."""
    eng = target_engine or engine
    url = db_url or DATABASE_URL
    if is_mysql_url(url):
        try:
            with eng.connect() as conn:
                val = conn.execute(
                    text(
                        "SELECT COALESCE(SUM(data_length + index_length), 0) "
                        "FROM information_schema.tables "
                        "WHERE table_schema = DATABASE()"
                    )
                ).scalar()
                return round(float(val or 0) / 1024.0, 1)
        except Exception:
            return 0.0

    if is_sqlite_url(url) and url.startswith("sqlite:///"):
        raw = url.replace("sqlite:///", "", 1)
        p = Path(raw)
        if p.exists():
            return round(p.stat().st_size / 1024.0, 1)
    fallback = DATA_DIR / "nettrack.db"
    return round(fallback.stat().st_size / 1024.0, 1) if fallback.exists() else 0.0


def ensure_schema(target_engine: Optional[Engine] = None):
    """Create tables and safely add new columns using dialect-agnostic SQLAlchemy inspection
    (supports both MySQL/MariaDB and SQLite)."""
    import app.models  # noqa: F401

    eng = target_engine or engine
    Base.metadata.create_all(bind=eng)

    migrations = {
        "vlans": {
            "default_admin_user": "VARCHAR(100)",
            "default_admin_password_enc": "TEXT",
        },
        "ip_addresses": {
            "vendor": "VARCHAR(120)",
            "open_ports": "VARCHAR(120)",
        },
        "devices": {
            "vendor": "VARCHAR(120)",
            "manufacturer": "VARCHAR(120)",
            "model": "VARCHAR(120)",
            "serial_number": "VARCHAR(120)",
            "domain_workgroup": "VARCHAR(120)",
            "os_build": "VARCHAR(120)",
            "cpu_model": "VARCHAR(160)",
            "cpu_cores": "INTEGER",
            "ram_gb": "FLOAT",
            "storage_total_gb": "FLOAT",
            "storage_free_gb": "FLOAT",
            "disk_details": "TEXT",
            "logged_in_user": "VARCHAR(120)",
            "uptime": "VARCHAR(120)",
            "open_ports": "VARCHAR(120)",
            "admin_username": "VARCHAR(100)",
            "admin_password_enc": "TEXT",
            "winrm_port": "INTEGER NOT NULL DEFAULT 5985",
            "last_scanned": "DATETIME",
            "last_scan_method": "VARCHAR(40)",
            "last_scan_error": "VARCHAR(255)",
            "installed_software": "TEXT",
            "asset_tag": "VARCHAR(60)",
            "purchase_date": "VARCHAR(40)",
            "warranty_expiry": "VARCHAR(40)",
            "printer_toner_pct": "INTEGER",
            "printer_page_count": "INTEGER",
            "switch_name": "VARCHAR(128)",
            "switch_port": "VARCHAR(80)",
            "switch_vlan": "VARCHAR(32)",
            "port_last_seen_at": "DATETIME",
            "ssl_cert_expiry": "VARCHAR(30)",
            "ssl_cert_issuer": "VARCHAR(160)",
            "tls_version": "VARCHAR(30)",
            "security_risk": "VARCHAR(20)",
            "security_findings": "TEXT",
        },
        "tickets": {
            "hardware_specs": "TEXT",
            "description": "TEXT",
            "requester": "VARCHAR(120)",
            "department": "VARCHAR(100)",
            "source": "VARCHAR(60)",
            "activity_log": "TEXT",
            "attachment_filename": "VARCHAR(255)",
            "assigned_to_id": "INTEGER",
            "assigned_at": "DATETIME",
            "manager_instructions": "TEXT",
            "ip_phone_id": "INTEGER",
        },
        "team_members": {
            "role_specialty": "VARCHAR(100) NOT NULL DEFAULT 'Desktop Support'",
            "email_or_ext": "VARCHAR(120)",
            "telegram_chat_id": "VARCHAR(60)",
            "is_active": "BOOLEAN NOT NULL DEFAULT 1",
        },
        "staff_users": {
            "role": "VARCHAR(32) NOT NULL DEFAULT 'viewer'",
        },
        "ticket_diagnostic_snapshots": {
            "ip_phone_id": "INTEGER",
        },
        "ticket_remediation_runs": {
            "ip_phone_id": "INTEGER",
        },
    }

    insp = inspect(eng)
    preparer = eng.dialect.identifier_preparer
    is_mysql = eng.dialect.name in ("mysql", "mariadb")

    with eng.begin() as conn:
        for table_name, cols in migrations.items():
            if not insp.has_table(table_name):
                continue
            existing = {c["name"] for c in insp.get_columns(table_name)}
            quoted_tbl = preparer.quote(table_name)
            for col_name, col_type in cols.items():
                if col_name not in existing:
                    quoted_col = preparer.quote(col_name)
                    conn.execute(
                        text(f"ALTER TABLE {quoted_tbl} ADD COLUMN {quoted_col} {col_type}")
                    )
        if is_mysql and insp.has_table("staff_users"):
            try:
                conn.execute(
                    text("ALTER TABLE `staff_users` MODIFY COLUMN `role` VARCHAR(32) NOT NULL DEFAULT 'viewer'")
                )
            except Exception:
                pass
        if insp.has_table("staff_users"):
            try:
                conn.execute(
                    text(
                        "UPDATE staff_users SET role = LOWER(TRIM(role)) "
                        "WHERE role IS NOT NULL "
                        "AND LOWER(TRIM(role)) IN ('admin', 'manager', 'technician', 'viewer') "
                        "AND role != LOWER(TRIM(role))"
                    )
                )
            except Exception:
                pass
        if is_mysql and insp.has_table("tickets") and insp.has_table("ip_phones"):
            try:
                existing_fks = {fk.get("name") for fk in insp.get_foreign_keys("tickets")}
                if "fk_tickets_ip_phone" not in existing_fks:
                    conn.execute(
                        text(
                            "ALTER TABLE `tickets` ADD CONSTRAINT `fk_tickets_ip_phone` "
                            "FOREIGN KEY (`ip_phone_id`) REFERENCES `ip_phones`(`id`) ON DELETE SET NULL"
                        )
                    )
            except Exception:
                pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
