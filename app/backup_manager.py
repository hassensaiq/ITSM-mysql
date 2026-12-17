"""Consistent online MySQL (`mysqldump`) & SQLite + Fernet Vault backup manager for NetTrack.

- On MySQL / MariaDB: runs `mysqldump --single-transaction --default-character-set=utf8mb4`
  (passing the password via `MYSQL_PWD`, never on argv) and zips the `.sql` dump + `.fernet.key`.
- On SQLite: uses `sqlite3`'s built-in Online Backup API (`Connection.backup`) so active WAL
  transactions are cleanly captured without locking out live web requests.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit
import zipfile

from sqlalchemy import text

from app.database import DATA_DIR, DATABASE_URL, engine, is_mysql_url
from app.security import KEY_FILE


def _resolve_sqlite_path(db_url: Optional[str] = None) -> Optional[Path]:
    url = db_url or DATABASE_URL
    if not url.startswith("sqlite:///"):
        return None
    raw = url.replace("sqlite:///", "", 1)
    p = Path(raw)
    return p if p.exists() else None


def _parse_mysql_url(url: str) -> Dict[str, object]:
    """Parse a SQLAlchemy MySQL/MariaDB URL into host, port, user, password, database."""
    parts = urlsplit(url)
    db_name = (parts.path or "").lstrip("/")
    return {
        "host": parts.hostname or "localhost",
        "port": int(parts.port or 3306),
        "user": unquote(parts.username or ""),
        "password": unquote(parts.password or ""),
        "database": db_name,
    }


def _find_mysqldump() -> Optional[str]:
    found = shutil.which("mysqldump")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\MySQL\MySQL Server 8.4\bin\mysqldump.exe",
        r"C:\Program Files\MySQL\MySQL Server 8.0\bin\mysqldump.exe",
        r"C:\Program Files\MariaDB 11.4\bin\mysqldump.exe",
        r"C:\Program Files\MariaDB 10.11\bin\mysqldump.exe",
        r"C:\xampp\mysql\bin\mysqldump.exe",
    ):
        if Path(candidate).is_file():
            return candidate
    return None


def _run_mysqldump(db_url: str, output_sql: Path) -> None:
    """Execute mysqldump cleanly using MYSQL_PWD so credentials are never exposed in argv."""
    exe = _find_mysqldump()
    if not exe:
        raise RuntimeError(
            "mysqldump executable not found in PATH. Install MySQL/MariaDB client tools or add mysqldump to PATH."
        )
    cfg = _parse_mysql_url(db_url)
    if not cfg["database"]:
        raise RuntimeError("MySQL DATABASE_URL is missing a database name.")

    cmd = [
        exe,
        "--single-transaction",
        "--quick",
        "--routines",
        "--triggers",
        "--default-character-set=utf8mb4",
        f"--host={cfg['host']}",
        f"--port={cfg['port']}",
    ]
    if cfg["user"]:
        cmd.append(f"--user={cfg['user']}")
    cmd.append(str(cfg["database"]))

    env = os.environ.copy()
    if cfg["password"]:
        env["MYSQL_PWD"] = str(cfg["password"])

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    with output_sql.open("wb") as out_fh:
        res = subprocess.run(
            cmd,
            stdout=out_fh,
            stderr=subprocess.PIPE,
            env=env,
            timeout=180,
            creationflags=creation_flags,
            check=False,
        )
    if res.returncode != 0:
        err_msg = (res.stderr or b"").decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"mysqldump failed (exit {res.returncode}): {err_msg or 'unknown error'}")


def _collect_table_counts_sqlalchemy() -> Dict[str, int]:
    counts: Dict[str, int] = {}
    with engine.connect() as conn:
        for tbl in ("vlans", "devices", "tickets", "team_members", "kb_articles", "device_events"):
            try:
                counts[tbl] = int(conn.execute(text(f"SELECT COUNT(*) FROM {tbl}")).scalar() or 0)
            except Exception:
                counts[tbl] = 0
    return counts


def get_backups_dir() -> Path:
    db_path = _resolve_sqlite_path()
    base = (db_path.parent / "backups") if db_path else (DATA_DIR / "backups")
    base.mkdir(parents=True, exist_ok=True)
    return base


BACKUPS_DIR = DATA_DIR / "backups"


def list_backups() -> List[Dict[str, object]]:
    """Return metadata for existing backup archives sorted newest-first."""
    bdir = get_backups_dir()
    items: List[Dict[str, object]] = []
    for p in sorted(bdir.glob("NetTrack_Backup_*.zip"), key=lambda x: x.stat().st_mtime, reverse=True):
        st = p.stat()
        items.append(
            {
                "filename": p.name,
                "size_kb": round(st.st_size / 1024.0, 1),
                "created_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "mtime": st.st_mtime,
            }
        )
    return items


def create_backup(
    retention_count: int = 7,
    secondary_dir: Optional[str] = None,
    include_vault_key: bool = True,
    db_url: Optional[str] = None,
) -> Dict[str, object]:
    """Create a consistent MySQL (`mysqldump`) or SQLite + Fernet key ZIP backup and prune old archives."""
    active_url = db_url or DATABASE_URL
    bdir = get_backups_dir()

    ts_label = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    zip_name = f"NetTrack_Backup_{ts_label}.zip"
    zip_path = bdir / zip_name
    counter = 1
    while zip_path.exists():
        zip_name = f"NetTrack_Backup_{ts_label}_{counter}.zip"
        zip_path = bdir / zip_name
        counter += 1

    counts: Dict[str, int] = {}
    with tempfile.TemporaryDirectory(prefix="nt_bak_") as tmp_dir:
        tmp_root = Path(tmp_dir)

        if is_mysql_url(active_url):
            cfg = _parse_mysql_url(active_url)
            sql_name = f"{cfg['database'] or 'nettrack'}_mysql.sql"
            dump_file = tmp_root / sql_name
            _run_mysqldump(active_url, dump_file)
            counts = _collect_table_counts_sqlalchemy()
            archive_entries: List[Tuple[Path, str]] = [(dump_file, sql_name)]
            manifest = {
                "app": "NetTrack",
                "engine": "mysql",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "database_name": cfg["database"],
                "database_file": sql_name,
                "includes_vault_key": bool(include_vault_key and KEY_FILE.exists()),
                "counts": counts,
            }
        else:
            db_path = _resolve_sqlite_path(active_url)
            if not db_path:
                raise RuntimeError("SQLite database file not found for backup.")

            snap_db = tmp_root / "nettrack.db"
            src_conn = sqlite3.connect(str(db_path), timeout=15)
            dst_conn = sqlite3.connect(str(snap_db))
            try:
                src_conn.backup(dst_conn)
                for tbl in ("vlans", "devices", "tickets", "team_members", "kb_articles", "device_events"):
                    try:
                        counts[tbl] = int(dst_conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
                    except Exception:
                        counts[tbl] = 0
            finally:
                dst_conn.close()
                src_conn.close()

            archive_entries = [(snap_db, "nettrack.db")]
            manifest = {
                "app": "NetTrack",
                "engine": "sqlite",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "database_file": db_path.name,
                "includes_vault_key": bool(include_vault_key and KEY_FILE.exists()),
                "counts": counts,
            }

        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for src_path, arc_name in archive_entries:
                zf.write(src_path, arcname=arc_name)
            if include_vault_key and KEY_FILE.exists():
                zf.write(KEY_FILE, arcname=".fernet.key")
            zf.writestr("backup_manifest.json", json.dumps(manifest, indent=2))

    # Optional secondary off-box copy (USB drive, secondary disk, or UNC network share)
    copied_secondary = None
    secondary_error = None
    if secondary_dir and secondary_dir.strip():
        try:
            dest_root = Path(secondary_dir.strip())
            dest_root.mkdir(parents=True, exist_ok=True)
            dest_file = dest_root / zip_name
            shutil.copy2(zip_path, dest_file)
            copied_secondary = str(dest_file)
        except Exception as exc:
            secondary_error = str(exc)

    # Prune backups beyond retention_count
    keep = max(1, min(int(retention_count or 7), 90))
    all_zips = sorted(bdir.glob("NetTrack_Backup_*.zip"), key=lambda x: x.stat().st_mtime, reverse=True)
    pruned = 0
    for old in all_zips[keep:]:
        try:
            old.unlink()
            pruned += 1
        except OSError:
            pass

    size_kb = round(zip_path.stat().st_size / 1024.0, 1)
    return {
        "filename": zip_name,
        "path": str(zip_path),
        "size_kb": size_kb,
        "counts": counts,
        "pruned": pruned,
        "copied_secondary": copied_secondary,
        "secondary_error": secondary_error,
    }


def delete_backup(filename: str) -> bool:
    """Safely delete a named backup archive inside the backups directory."""
    safe = Path(filename).name
    if safe != filename or not safe.startswith("NetTrack_Backup_") or not safe.endswith(".zip"):
        return False
    target = get_backups_dir() / safe
    if not target.exists() or not target.is_file():
        return False
    target.unlink()
    return True


def resolve_backup_file(filename: str) -> Optional[Path]:
    safe = Path(filename).name
    if safe != filename or not safe.startswith("NetTrack_Backup_") or not safe.endswith(".zip"):
        return None
    target = get_backups_dir() / safe
    return target if target.exists() and target.is_file() else None
