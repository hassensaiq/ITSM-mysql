"""Private One-Way Drop Box & Per-PC File Transfer helpers for NetTrack.

Senders anywhere on the LAN can upload files into:
    data/secure_dropbox/<SENDER_FOLDER>/<filename>
Viewing, listing, downloading, and opening in Explorer are strictly isolated
inside each PC folder without path traversal.
"""

import asyncio
from datetime import datetime, timezone
from pathlib import Path
import re
import socket
from typing import Dict, List, Optional, Tuple

from fastapi import Request, UploadFile
from sqlalchemy.orm import Session

from app.database import DATA_DIR
from app.models import Device

SECURE_DROPBOX_DIR = DATA_DIR / "secure_dropbox"
SECURE_DROPBOX_DIR.mkdir(parents=True, exist_ok=True)

LOCALHOST_HOSTS = ("127.0.0.1", "::1")
MAX_DROPBOX_FILE_BYTES = 250 * 1024 * 1024  # 250 MB per file

_WIN_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *{f"COM{i}" for i in range(1, 10)},
    *{f"LPT{i}" for i in range(1, 10)},
}


def is_localhost_request(request: Optional[Request]) -> bool:
    """Strictly allow only direct loopback connections (127.0.0.1 or ::1).

    Never inspects X-Forwarded-For or Host headers to prevent spoofing.
    """
    if request is None or request.client is None or not request.client.host:
        return False
    return request.client.host.strip() in LOCALHOST_HOSTS


def extract_direct_client_ip(request: Optional[Request]) -> str:
    """Return the sender's direct socket IP from request.client.host."""
    if request is None or request.client is None or not request.client.host:
        return "unknown"
    raw = request.client.host.strip()
    if raw.startswith("::ffff:"):
        raw = raw[7:]
    return raw or "unknown"


def _sanitize_segment(raw: str, max_len: int = 64) -> str:
    """Sanitize a single path segment (no slashes, '..' traversal, or illegal chars)."""
    text = (raw or "").replace("\x00", "").strip()
    if not text or text in (".", ".."):
        return ""
    text = re.sub(r"[\\/]+", "_", text)
    while ".." in text:
        text = text.replace("..", "_")
    text = re.sub(r"\s+", "_", text)
    text = re.sub(r"[^A-Za-z0-9._-]", "_", text)
    text = re.sub(r"_+", "_", text).strip("._-")
    if not text:
        return ""
    text = text[:max_len].strip("._-")
    if not text or text in (".", ".."):
        return ""
    if text.upper() in _WIN_RESERVED_NAMES:
        text = f"node_{text}"
    return text


def sanitize_drop_filename(raw_filename: Optional[str], max_len: int = 140) -> str:
    """Sanitize an uploaded filename cleanly while preserving a safe extension."""
    raw = (raw_filename or "").replace("\x00", "").replace("\\", "/")
    base = raw.split("/")[-1].strip()
    if not base or base in (".", ".."):
        return "upload.bin"

    p = Path(base)
    raw_stem = p.stem
    raw_ext = p.suffix

    if not raw_stem and raw_ext:
        raw_stem = raw_ext.lstrip(".")
        raw_ext = ""

    clean_stem = _sanitize_segment(raw_stem, max_len=max(16, max_len - 20))
    clean_ext = ""
    if raw_ext:
        ext_body = re.sub(r"[^A-Za-z0-9]", "", raw_ext.lstrip("."))[:16]
        if ext_body:
            clean_ext = f".{ext_body.lower()}"

    if not clean_stem:
        clean_stem = "upload"
    candidate = f"{clean_stem}{clean_ext}"
    if candidate.split(".")[0].upper() in _WIN_RESERVED_NAMES:
        candidate = f"file_{candidate}"
    return candidate


async def reverse_dns_lookup(ip: str, timeout: float = 0.5) -> Optional[str]:
    """Perform a non-blocking reverse DNS lookup via socket.gethostbyaddr(ip)."""
    clean_ip = (ip or "").strip()
    if not clean_ip or clean_ip in ("unknown", "testclient"):
        return None
    loop = asyncio.get_running_loop()
    try:
        host, _, _ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, clean_ip),
            timeout=timeout,
        )
        host = (host or "").strip()
        if host and host != clean_ip:
            return host
    except Exception:
        return None
    return None


def _short_hostname(hostname: Optional[str]) -> str:
    """Extract a clean short workstation name from FQDN while ignoring placeholder names."""
    h = (hostname or "").strip()
    if not h or h.upper().startswith("HOST-"):
        return ""
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", h):
        return ""
    short = h.split(".")[0].strip()
    return _sanitize_segment(short, max_len=40)


def get_device_transfer_folder(device: Device) -> str:
    """Return a deterministic, path-safe per-PC folder name inside SECURE_DROPBOX_DIR."""
    short_host = _short_hostname(getattr(device, "hostname", None))
    ip_seg = _sanitize_segment(str(getattr(device, "ip_address", "") or "").replace(":", "_"), max_len=45)
    parts = [p for p in [short_host or f"pc_{device.id}", ip_seg] if p]
    return _sanitize_segment("_".join(parts), max_len=96) or f"pc_{device.id}"


async def resolve_sender_identity(
    request: Request,
    db: Session,
    sender_name: str = "",
) -> Dict[str, Optional[str]]:
    """Identify sender via direct IP, devices table, reverse DNS (gethostbyaddr), and form input."""
    ip = extract_direct_client_ip(request)

    lookup_ips = [ip]
    if ip == "::1":
        lookup_ips.append("127.0.0.1")
    elif ip == "127.0.0.1":
        lookup_ips.append("::1")

    device = db.query(Device).filter(Device.ip_address.in_(lookup_ips)).first()
    rdns_host = await reverse_dns_lookup(ip, timeout=0.5)

    db_hostname = device.hostname if (device and device.hostname) else None
    raw_hostname = db_hostname if (db_hostname and not db_hostname.startswith("HOST-")) else (rdns_host or db_hostname)

    host_label = _short_hostname(raw_hostname)
    name_label = _sanitize_segment(sender_name, max_len=40)

    if ip == "::1":
        ip_label = "localhost"
    else:
        ip_label = _sanitize_segment(ip.replace(":", "_"), max_len=45) or "unknown"

    parts: List[str] = []
    if name_label:
        parts.append(name_label)
    if host_label and host_label.lower() != name_label.lower():
        parts.append(host_label)
    if ip_label and ip_label.lower() not in {p.lower() for p in parts}:
        parts.append(ip_label)

    folder_name = _sanitize_segment("_".join(parts), max_len=96) or ip_label
    return {
        "ip": ip,
        "hostname": raw_hostname,
        "device": device,
        "device_hostname": db_hostname,
        "rdns_hostname": rdns_host,
        "sender_name": sender_name.strip(),
        "folder_name": folder_name,
    }


def _unique_target_path(sender_dir: Path, filename: str) -> Path:
    """Return a non-colliding file path strictly inside sender_dir."""
    root = sender_dir.resolve()
    candidate = (root / filename).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError("Unsafe file path")
    if not candidate.exists():
        return candidate

    stem = Path(filename).stem
    ext = Path(filename).suffix
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    numbered = (root / f"{stem}_{stamp}{ext}").resolve()
    idx = 1
    while numbered.exists():
        numbered = (root / f"{stem}_{stamp}_{idx}{ext}").resolve()
        idx += 1
    if not numbered.is_relative_to(root):
        raise ValueError("Unsafe file path")
    return numbered


async def save_drop_upload_file(
    upload: UploadFile,
    folder_name: str,
    base_dir: Optional[Path] = None,
    max_bytes: int = MAX_DROPBOX_FILE_BYTES,
) -> Optional[dict]:
    """Stream an uploaded file safely into base_dir/<folder_name>/ without path traversal."""
    safe_folder = _sanitize_segment(folder_name, max_len=96)
    if not safe_folder:
        raise ValueError("Invalid sender folder name")

    base_resolved = (base_dir or SECURE_DROPBOX_DIR).resolve()
    base_resolved.mkdir(parents=True, exist_ok=True)
    sender_dir = (base_resolved / safe_folder).resolve()
    if sender_dir.parent != base_resolved:
        raise ValueError("Unsafe sender folder path")
    sender_dir.mkdir(parents=True, exist_ok=True)

    safe_filename = sanitize_drop_filename(upload.filename)
    dest = _unique_target_path(sender_dir, safe_filename)

    total = 0
    chunk_size = 1024 * 256
    try:
        with dest.open("wb") as out_fh:
            while True:
                chunk = await upload.read(chunk_size)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(
                        f"File '{safe_filename}' exceeds the {max_bytes // (1024 * 1024)} MB limit."
                    )
                out_fh.write(chunk)
        if total == 0:
            dest.unlink(missing_ok=True)
            return None
    except Exception:
        dest.unlink(missing_ok=True)
        raise

    return {
        "filename": dest.name,
        "original_filename": (upload.filename or safe_filename).replace("\x00", ""),
        "size_bytes": total,
        "size_label": format_bytes(total),
    }


def format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024.0:.1f} KB"
    if num_bytes < 1024 * 1024 * 1024:
        return f"{num_bytes / (1024.0 * 1024.0):.2f} MB"
    return f"{num_bytes / (1024.0 * 1024.0 * 1024.0):.2f} GB"


def resolve_dropbox_folder(
    folder: Optional[str],
    base_dir: Optional[Path] = None,
) -> Optional[Path]:
    """Resolve an existing sender folder strictly inside base_dir (or base_dir when None)."""
    root = (base_dir or SECURE_DROPBOX_DIR).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if not folder:
        return root
    if (
        "/" in folder
        or "\\" in folder
        or ".." in folder
        or "\x00" in folder
        or Path(folder).name != folder
    ):
        return None
    candidate = (root / folder).resolve()
    if candidate.parent != root or not candidate.is_dir():
        return None
    return candidate


def resolve_dropbox_file(
    folder: str,
    filename: str,
    base_dir: Optional[Path] = None,
) -> Optional[Path]:
    """Resolve an existing file strictly inside base_dir/<folder>/<filename>."""
    if (
        not folder
        or not filename
        or "/" in filename
        or "\\" in filename
        or ".." in filename
        or "\x00" in filename
        or Path(filename).name != filename
    ):
        return None
    folder_dir = resolve_dropbox_folder(folder, base_dir=base_dir)
    if folder_dir is None:
        return None
    target = (folder_dir / filename).resolve()
    if target.parent != folder_dir or not target.is_file():
        return None
    return target


def list_device_folder_files(
    folder: str,
    base_dir: Optional[Path] = None,
) -> List[dict]:
    """List files inside a single isolated PC folder without scanning other PCs."""
    folder_dir = resolve_dropbox_folder(folder, base_dir=base_dir)
    if folder_dir is None:
        return []
    files: List[dict] = []
    for f in folder_dir.iterdir():
        if not f.is_file() or f.name.startswith("."):
            continue
        st = f.stat()
        files.append(
            {
                "name": f.name,
                "size_bytes": st.st_size,
                "size_label": format_bytes(st.st_size),
                "mtime": st.st_mtime,
                "received_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime(
                    "%Y-%m-%d %H:%M UTC"
                ),
            }
        )
    files.sort(key=lambda item: item["mtime"], reverse=True)
    return files


def list_dropbox_inbox(
    base_dir: Optional[Path] = None,
) -> Tuple[List[dict], int, int]:
    """Scan secure_dropbox for received sender folders and files (localhost inbox only)."""
    root = (base_dir or SECURE_DROPBOX_DIR).resolve()
    root.mkdir(parents=True, exist_ok=True)

    folders: List[dict] = []
    total_files = 0
    total_bytes = 0

    for entry in root.iterdir():
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        files = list_device_folder_files(entry.name, base_dir=root)
        if not files:
            continue
        folder_bytes = sum(f["size_bytes"] for f in files)
        latest_mtime = max(f["mtime"] for f in files)
        total_files += len(files)
        total_bytes += folder_bytes
        folders.append(
            {
                "folder": entry.name,
                "file_count": len(files),
                "total_bytes": folder_bytes,
                "total_size_label": format_bytes(folder_bytes),
                "latest_mtime": latest_mtime,
                "latest_at": datetime.fromtimestamp(latest_mtime, tz=timezone.utc).strftime(
                    "%Y-%m-%d %H:%M UTC"
                ),
                "files": files,
            }
        )

    folders.sort(key=lambda item: item["latest_mtime"], reverse=True)
    return folders, total_files, total_bytes
