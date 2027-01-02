"""Standalone NetTrack Live Remote Support & Hardware Inventory Client Agent.

Connects outbound via WebSocket to `ws://<SERVER_HOST>:8008/ws/agent/<LOCAL_IP>`:
  - Zero inbound firewall ports needed on client workstations.
  - Sends full hardware/OS inventory JSON on connect.
  - Sits idle (~0% CPU) until a browser viewer sends `start_stream`; stops on `stop_stream`.
  - Defaults to `control_enabled = False` (View-Only) until explicitly toggled from the viewer.
  - Enforces `pyautogui.FAILSAFE = True` and auto-reconnects on disconnect.

Usage:
    python agent/client_agent.py --server 192.168.10.58 --port 8008
"""

import argparse
import asyncio
import getpass
import io
import json
import logging
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple

import mss
import psutil
import pyautogui
import websockets
from PIL import Image

# Emergency corner failsafe: moving mouse to top-left corner aborts PyAutoGUI actions
pyautogui.FAILSAFE = True
pyautogui.PAUSE = 0.0

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [NetTrack-Agent] %(levelname)s: %(message)s",
)
logger = logging.getLogger("nettrack.client_agent")

# Browser KeyboardEvent.key -> PyAutoGUI key name mapping
KEY_NAME_MAP: Dict[str, str] = {
    "enter": "enter",
    "return": "enter",
    "backspace": "backspace",
    "tab": "tab",
    "escape": "esc",
    "esc": "esc",
    "delete": "delete",
    "del": "delete",
    "insert": "insert",
    "home": "home",
    "end": "end",
    "pageup": "pageup",
    "pagedown": "pagedown",
    "arrowup": "up",
    "arrowdown": "down",
    "arrowleft": "left",
    "arrowright": "right",
    "up": "up",
    "down": "down",
    "left": "left",
    "right": "right",
    " ": "space",
    "space": "space",
    "spacebar": "space",
    "control": "ctrl",
    "ctrl": "ctrl",
    "shift": "shift",
    "alt": "alt",
    "meta": "win",
    "win": "win",
    "winleft": "winleft",
    "capslock": "capslock",
    "printscreen": "printscreen",
    "pause": "pause",
}
for _fn in range(1, 13):
    KEY_NAME_MAP[f"f{_fn}"] = f"f{_fn}"


def detect_local_ip(server_host: str, server_port: int = 8008) -> str:
    """Detect the outbound LAN IPv4 address used to reach the NetTrack server."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((server_host, server_port))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()

    for _iface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith(("127.", "169.254.")):
                return addr.address
    return "127.0.0.1"


def detect_mac_for_ip(local_ip: str) -> Optional[str]:
    """Return the NIC MAC address associated with local_ip (or first physical NIC)."""
    fallback: Optional[str] = None
    af_link = getattr(psutil, "AF_LINK", None)
    for _iface, addrs in psutil.net_if_addrs().items():
        has_ip = any(a.family == socket.AF_INET and a.address == local_ip for a in addrs)
        for addr in addrs:
            if af_link is not None and addr.family == af_link and addr.address:
                mac = addr.address.strip().replace("-", ":").upper()
                if len(mac) == 17 and mac not in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
                    if has_ip:
                        return mac
                    if fallback is None:
                        fallback = mac
    if fallback:
        return fallback
    node = uuid.getnode()
    return ":".join(f"{(node >> shift) & 0xFF:02X}" for shift in range(40, -1, -8))


def collect_inventory(local_ip: str) -> Dict[str, Any]:
    """Gather hardware, OS, memory, storage, and active session details using psutil."""
    vm = psutil.virtual_memory()
    ram_gb = round(vm.total / (1024 ** 3), 2)

    total_disk_bytes = 0
    free_disk_bytes = 0
    disk_parts: List[str] = []
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in (part.opts or "").lower() or not part.fstype:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
            if usage.total <= 0:
                continue
            total_disk_bytes += usage.total
            free_disk_bytes += usage.free
            disk_parts.append(
                f"{part.device.rstrip(os.sep)} {usage.free / (1024 ** 3):.1f}/{usage.total / (1024 ** 3):.1f} GB free"
            )
        except OSError:
            continue

    uptime_sec = max(0, int(time.time() - psutil.boot_time()))
    days, rem = divmod(uptime_sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    uptime_str = f"{days}d {hours}h {mins}m"

    os_name = f"{platform.system()} {platform.release()}".strip()
    if platform.system() == "Windows":
        os_name = f"Microsoft {os_name}"

    cpu_name = platform.processor() or platform.machine() or "Unknown CPU"
    screen_w, screen_h = 0, 0
    try:
        sz = pyautogui.size()
        screen_w, screen_h = int(sz.width), int(sz.height)
    except Exception:
        pass

    return {
        "hostname": socket.gethostname(),
        "ip_address": local_ip,
        "mac_address": detect_mac_for_ip(local_ip),
        "os_firmware": os_name,
        "os_build": platform.version(),
        "cpu_model": cpu_name,
        "cpu_cores": psutil.cpu_count(logical=False) or psutil.cpu_count(logical=True),
        "ram_gb": ram_gb,
        "storage_total_gb": round(total_disk_bytes / (1024 ** 3), 2) if total_disk_bytes else None,
        "storage_free_gb": round(free_disk_bytes / (1024 ** 3), 2) if total_disk_bytes else None,
        "disk_details": "; ".join(disk_parts[:6]) if disk_parts else None,
        "logged_in_user": getpass.getuser(),
        "uptime": uptime_str,
        "screen_width": screen_w,
        "screen_height": screen_h,
    }


def _read_windows_event_errors_sync() -> List[Dict[str, Any]]:
    """Read the last 5 Critical/Error Windows Event Log entries (strictly read-only)."""
    if platform.system() != "Windows":
        return []
    ps_cmd = (
        "$ev = Get-WinEvent -FilterHashtable @{LogName=@('System','Application'); Level=@(1,2)} "
        "-MaxEvents 5 -ErrorAction SilentlyContinue | "
        "Select-Object @{N='time';E={$_.TimeCreated.ToString('o')}},"
        "@{N='level';E={$_.LevelDisplayName}},"
        "@{N='source';E={$_.ProviderName}},"
        "@{N='event_id';E={$_.Id}},"
        "@{N='message';E={($_.Message -split \"`r?`n\")[0]}}; "
        "if ($ev) { $ev | ConvertTo-Json -Compress } else { '[]' }"
    )
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=creation_flags,
            check=False,
        )
        raw = (res.stdout or "").strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            parsed = [parsed]
        if not isinstance(parsed, list):
            return []
        out: List[Dict[str, Any]] = []
        for item in parsed[:5]:
            if isinstance(item, dict):
                out.append(
                    {
                        "time": str(item.get("time") or ""),
                        "level": str(item.get("level") or "Error"),
                        "source": str(item.get("source") or ""),
                        "event_id": item.get("event_id"),
                        "message": str(item.get("message") or "")[:300],
                    }
                )
        return out
    except Exception:
        return []


def collect_diagnostic_snapshot(local_ip: str) -> Dict[str, Any]:
    """Collect a strictly read-only point-in-time system diagnostic snapshot."""
    # Prime per-process CPU counters before measuring system CPU over 0.5s
    primed = []
    for proc in psutil.process_iter(["pid", "name", "memory_percent"]):
        try:
            proc.cpu_percent(interval=None)
            primed.append(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    cpu_pct = round(float(psutil.cpu_percent(interval=0.5)), 1)
    ram_pct = round(float(psutil.virtual_memory().percent), 1)

    free_disk_bytes = 0
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in (part.opts or "").lower() or not part.fstype:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
            if usage.total > 0:
                free_disk_bytes += usage.free
        except OSError:
            continue
    disk_free_gb = round(free_disk_bytes / (1024 ** 3), 2)
    uptime_seconds = max(0, int(time.time() - psutil.boot_time()))

    proc_rows: List[Dict[str, Any]] = []
    for proc in primed:
        try:
            p_cpu = round(float(proc.cpu_percent(interval=None) or 0.0), 1)
            p_mem = round(float(proc.info.get("memory_percent") or 0.0), 1)
            proc_rows.append(
                {
                    "pid": proc.info.get("pid"),
                    "name": proc.info.get("name") or "unknown",
                    "cpu_percent": p_cpu,
                    "memory_percent": p_mem,
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    proc_rows.sort(key=lambda r: (r["cpu_percent"], r["memory_percent"]), reverse=True)
    top_processes = proc_rows[:5]

    recent_errors = _read_windows_event_errors_sync()

    return {
        "captured_by": "agent_auto",
        "status": "completed",
        "cpu_percent": cpu_pct,
        "ram_used_pct": ram_pct,
        "disk_free_gb": disk_free_gb,
        "uptime_seconds": uptime_seconds,
        "ip_address": local_ip,
        "top_processes": top_processes,
        "recent_errors": recent_errors,
        "extra": {
            "hostname": socket.gethostname(),
            "os": f"{platform.system()} {platform.release()}".strip(),
        },
    }


def _run_static_cmd(args: List[str], timeout_sec: float = 30.0) -> Tuple[int, str]:
    """Execute a static, shell=False command list with strict timeout."""
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    res = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=max(1.0, timeout_sec),
        shell=False,
        creationflags=creation_flags,
        check=False,
    )
    out = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
    return int(res.returncode), out[:1800]


def _playbook_restart_print_spooler() -> Tuple[str, str, int]:
    if platform.system() != "Windows":
        return "failed", "Print Spooler remediation is only supported on Windows endpoints.", 1
    t0 = time.monotonic()
    rc1, out1 = _run_static_cmd(["net", "stop", "Spooler"], timeout_sec=15.0)
    rem = max(5.0, 30.0 - (time.monotonic() - t0))
    rc2, out2 = _run_static_cmd(["net", "start", "Spooler"], timeout_sec=rem)
    combined = "\n".join(p for p in [out1, out2] if p).strip()
    if rc2 == 0:
        return "success", combined or "Print Spooler service restarted successfully.", 0
    return "failed", combined or f"net start Spooler exited with code {rc2} (stop={rc1}).", rc2


def _playbook_flush_dns() -> Tuple[str, str, int]:
    if platform.system() != "Windows":
        return "failed", "ipconfig /flushdns is only supported on Windows endpoints.", 1
    rc, out = _run_static_cmd(["ipconfig", "/flushdns"], timeout_sec=30.0)
    return ("success" if rc == 0 else "failed"), (out or f"ipconfig /flushdns exited with code {rc}."), rc


def _playbook_renew_ip() -> Tuple[str, str, int]:
    if platform.system() != "Windows":
        return "failed", "ipconfig /release & /renew are only supported on Windows endpoints.", 1
    t0 = time.monotonic()
    rc1, out1 = _run_static_cmd(["ipconfig", "/release"], timeout_sec=15.0)
    rem = max(5.0, 30.0 - (time.monotonic() - t0))
    rc2, out2 = _run_static_cmd(["ipconfig", "/renew"], timeout_sec=rem)
    combined = "\n".join(p for p in [out1, out2] if p).strip()
    if rc2 == 0:
        return "success", combined or "DHCP lease renewed successfully.", 0
    return "failed", combined or f"ipconfig /renew exited with code {rc2} (release={rc1}).", rc2


def _playbook_clear_temp_cache() -> Tuple[str, str, int]:
    temp_root = Path(tempfile.gettempdir()).resolve()
    if not temp_root.is_dir():
        return "failed", "Temporary directory not found.", 1
    cutoff = time.time() - 86400.0
    removed_files = 0
    freed_bytes = 0
    skipped = 0
    for entry in temp_root.iterdir():
        try:
            resolved = entry.resolve()
            if not resolved.is_relative_to(temp_root):
                continue
            if resolved.is_file() and not resolved.is_symlink():
                st = resolved.stat()
                if st.st_mtime < cutoff:
                    resolved.unlink()
                    removed_files += 1
                    freed_bytes += st.st_size
        except OSError:
            skipped += 1
    freed_mb = freed_bytes / (1024.0 * 1024.0)
    return (
        "success",
        f"Removed {removed_files} stale temp file(s) ({freed_mb:.2f} MB freed); skipped {skipped} locked item(s).",
        0,
    )


def _playbook_restart_windows_update() -> Tuple[str, str, int]:
    if platform.system() != "Windows":
        return "failed", "Windows Update remediation is only supported on Windows endpoints.", 1
    t0 = time.monotonic()
    outputs: List[str] = []
    for args in (["net", "stop", "wuauserv"], ["net", "stop", "bits"]):
        rem = max(3.0, 30.0 - (time.monotonic() - t0))
        _rc, out = _run_static_cmd(args, timeout_sec=min(8.0, rem))
        if out:
            outputs.append(out)
    rem_bits = max(3.0, 30.0 - (time.monotonic() - t0))
    rc_bits, out_bits = _run_static_cmd(["net", "start", "bits"], timeout_sec=min(8.0, rem_bits))
    if out_bits:
        outputs.append(out_bits)
    rem_wu = max(3.0, 30.0 - (time.monotonic() - t0))
    rc_wu, out_wu = _run_static_cmd(["net", "start", "wuauserv"], timeout_sec=min(10.0, rem_wu))
    if out_wu:
        outputs.append(out_wu)
    combined = "\n".join(outputs).strip()
    if rc_wu == 0:
        return "success", combined or "Restarted Windows Update (wuauserv) and BITS services.", 0
    return "failed", combined or f"net start wuauserv exited with code {rc_wu} (bits={rc_bits}).", rc_wu


def _playbook_clear_browser_cache() -> Tuple[str, str, int]:
    if platform.system() != "Windows":
        return "failed", "Edge/Chrome cache cleanup is only supported on Windows endpoints.", 1
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if not local_app_data:
        return "failed", "LOCALAPPDATA environment variable is not set.", 1
    base = Path(local_app_data).resolve()
    cache_dirs = [
        base / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache",
        base / "Microsoft" / "Edge" / "User Data" / "Default" / "Code Cache",
        base / "Google" / "Chrome" / "User Data" / "Default" / "Cache",
        base / "Google" / "Chrome" / "User Data" / "Default" / "Code Cache",
    ]
    removed = 0
    freed = 0
    skipped = 0
    for cdir in cache_dirs:
        try:
            cdir_res = cdir.resolve()
            if not cdir_res.is_relative_to(base) or not cdir_res.is_dir():
                continue
            for item in cdir_res.rglob("*"):
                try:
                    resolved = item.resolve()
                    if not resolved.is_relative_to(cdir_res):
                        continue
                    if resolved.is_file() and not resolved.is_symlink():
                        sz = resolved.stat().st_size
                        resolved.unlink()
                        removed += 1
                        freed += sz
                except OSError:
                    skipped += 1
        except OSError:
            continue
    freed_mb = freed / (1024.0 * 1024.0)
    return (
        "success",
        f"Cleared {removed} Edge/Chrome cache file(s) ({freed_mb:.2f} MB freed); skipped {skipped} locked item(s).",
        0,
    )


def _playbook_disable_copilot() -> Tuple[str, str, int]:
    if platform.system() != "Windows":
        return "failed", "Playbook only supported on Windows endpoints.", 1
    cmds = [
        ["reg", "add", r"HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot", "/v", "TurnOffWindowsCopilot", "/t", "REG_DWORD", "/d", "1", "/f"],
        ["reg", "add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "/v", "ShowCopilotButton", "/t", "REG_DWORD", "/d", "0", "/f"],
        ["reg", "add", r"HKLM\Software\Policies\Microsoft\Windows\WindowsCopilot", "/v", "TurnOffWindowsCopilot", "/t", "REG_DWORD", "/d", "1", "/f"],
    ]
    notes = []
    hkcu_ok = True
    for idx, cmd in enumerate(cmds):
        rc, out = _run_static_cmd(cmd, timeout=10)
        if idx < 2 and rc != 0:
            hkcu_ok = False
        notes.append(f"cmd{idx+1}=rc{rc}" + (f" ({out})" if out and rc != 0 else ""))
    if hkcu_ok:
        return "success", "Windows Copilot disabled via policy (sign out/in or restart Explorer to refresh taskbar). " + "; ".join(notes), 0
    return "failed", "Failed to apply Copilot policy: " + "; ".join(notes), 1


def _playbook_clean_windows_update_cache() -> Tuple[str, str, int]:
    if platform.system() != "Windows":
        return "failed", "Playbook only supported on Windows endpoints.", 1
    dl_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "SoftwareDistribution" / "Download"
    rc1, o1 = _run_static_cmd(["net", "stop", "wuauserv"], timeout=15)
    rc2, o2 = _run_static_cmd(["net", "stop", "bits"], timeout=15)
    removed = 0
    skipped = 0
    freed = 0
    if dl_dir.exists() and dl_dir.is_dir():
        for root, _dirs, files in os.walk(dl_dir):
            for fname in files:
                fp = Path(root) / fname
                try:
                    sz = fp.stat().st_size
                    fp.unlink()
                    removed += 1
                    freed += sz
                except OSError:
                    skipped += 1
    rc3, o3 = _run_static_cmd(["net", "start", "bits"], timeout=15)
    rc4, o4 = _run_static_cmd(["net", "start", "wuauserv"], timeout=15)
    freed_mb = freed / (1024.0 * 1024.0)
    ok = (removed > 0 or skipped == 0) and (rc1 == 0 or rc4 == 0)
    summary = (
        f"Cleared {removed} Windows Update cache file(s) ({freed_mb:.2f} MB freed), "
        f"skipped {skipped} locked item(s). stop=({rc1},{rc2}) start=({rc3},{rc4})"
    )
    if not ok:
        msg = " | ".join(x for x in (o1, o2, o3, o4) if x)
        if msg:
            summary = f"{summary} | {msg}"
    return ("success" if ok else "failed"), summary[:1900], (0 if ok else 1)


def _playbook_optimize_windows_bloat() -> Tuple[str, str, int]:
    if platform.system() != "Windows":
        return "failed", "Playbook only supported on Windows endpoints.", 1
    reg_entries = [
        # Copilot
        (r"HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", "1"),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ShowCopilotButton", "0"),
        (r"HKLM\Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", "1"),
        # Widgets / News & Interests
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarDa", "0"),
        (r"HKLM\Software\Policies\Microsoft\Dsh", "AllowNewsAndInterests", "0"),
        # Bing Start search & Cortana
        (r"HKCU\Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", "1"),
        (r"HKLM\Software\Policies\Microsoft\Windows\Windows Search", "AllowCortana", "0"),
        # Xbox Game Bar / Background Capture
        (r"HKCU\System\GameConfigStore", "GameDVR_Enabled", "0"),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", "0"),
        # Background apps & Tips / Sponsored promos
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", "1"),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SoftLandingEnabled", "0"),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338389Enabled", "0"),
        (r"HKLM\Software\Policies\Microsoft\Windows\CloudContent", "DisableWindowsConsumerFeatures", "1"),
    ]
    applied = 0
    skipped = 0
    for key_path, val_name, val_data in reg_entries:
        rc, _out = _run_static_cmd(
            ["reg", "add", key_path, "/v", val_name, "/t", "REG_DWORD", "/d", val_data, "/f"],
            timeout=10,
        )
        if rc == 0:
            applied += 1
        else:
            skipped += 1
    status = "success" if applied > 0 else "failed"
    summary = (
        f"Applied {applied} Windows optimization policies ({skipped} HKLM/optional skipped). "
        "Disabled Copilot, Widgets, Bing Start search, Cortana, Game Bar capture, tips/promos, and background apps. "
        "Sign out/in or reboot to take full effect."
    )
    return status, summary, (0 if applied > 0 else 1)


WHITELISTED_PLAYBOOK_HANDLERS = {
    "restart_print_spooler": _playbook_restart_print_spooler,
    "flush_dns": _playbook_flush_dns,
    "renew_ip": _playbook_renew_ip,
    "clear_temp_cache": _playbook_clear_temp_cache,
    "restart_windows_update": _playbook_restart_windows_update,
    "clear_browser_cache": _playbook_clear_browser_cache,
    "disable_copilot": _playbook_disable_copilot,
    "clean_windows_update_cache": _playbook_clean_windows_update_cache,
    "optimize_windows_bloat": _playbook_optimize_windows_bloat,
}


def execute_whitelisted_playbook(run_id: int, playbook_key: str) -> Dict[str, Any]:
    """Execute a strictly whitelisted local remediation playbook with 30s timeout."""
    key = (playbook_key or "").strip()
    handler = WHITELISTED_PLAYBOOK_HANDLERS.get(key)
    t0 = time.monotonic()
    if handler is None:
        return {
            "run_id": run_id,
            "status": "failed",
            "output_summary": "Unknown or disallowed playbook",
            "exit_code": 1,
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }
    try:
        status, summary, exit_code = handler()
    except subprocess.TimeoutExpired:
        status, summary, exit_code = "timeout", f"Playbook '{key}' timed out after 30 seconds.", -1
    except Exception as exc:
        status, summary, exit_code = "failed", f"Playbook '{key}' error: {exc}", 1
    return {
        "run_id": run_id,
        "status": status,
        "output_summary": (summary or "")[:2000],
        "exit_code": exit_code,
        "duration_ms": max(1, int((time.monotonic() - t0) * 1000)),
    }


def _map_key(raw_key: str) -> Optional[str]:
    k = (raw_key or "").strip()
    if not k:
        return None
    low = k.lower()
    if low in KEY_NAME_MAP:
        return KEY_NAME_MAP[low]
    if len(k) == 1:
        return k.lower()
    return low


class RemoteSupportAgent:
    """Outbound WebSocket screen-streaming and remote-control agent."""

    def __init__(
        self,
        server_host: str,
        server_port: int = 8008,
        local_ip: Optional[str] = None,
        default_fps: int = 10,
        default_quality: int = 65,
        default_scale: float = 0.75,
        monitor_index: int = 1,
    ) -> None:
        self.server_host = server_host
        self.server_port = server_port
        self.local_ip = local_ip or detect_local_ip(server_host, server_port)
        self.streaming: bool = False
        self.control_enabled: bool = False
        self.fps: int = max(1, min(20, default_fps))
        self.quality: int = max(20, min(95, default_quality))
        self.scale: float = max(0.35, min(1.0, default_scale))
        self.monitor_index: int = max(1, monitor_index)
        self.agent_token: str = os.getenv("NETTRACK_AGENT_TOKEN", "").strip()
        self._mon_bounds: Tuple[int, int, int, int] = (0, 0, 1920, 1080)

    @property
    def ws_url(self) -> str:
        return f"ws://{self.server_host}:{self.server_port}/ws/agent/{self.local_ip}"

    def snapshot_url(self, ticket_id: int) -> str:
        return f"http://{self.server_host}:{self.server_port}/api/tickets/{ticket_id}/snapshots"

    def remediation_result_url(self, run_id: int) -> str:
        return f"http://{self.server_host}:{self.server_port}/api/remediations/{run_id}/result"

    def _post_json_sync(self, url: str, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json; charset=utf-8"}
        if self.agent_token:
            headers["X-Agent-Token"] = self.agent_token
        req = urllib.request.Request(url, data=body, method="POST", headers=headers)
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()

    def _post_snapshot_sync(self, ticket_id: int, snapshot: Dict[str, Any]) -> None:
        self._post_json_sync(self.snapshot_url(ticket_id), snapshot)

    async def _capture_and_post_snapshot(self, ticket_id: int) -> None:
        try:
            snap = await asyncio.to_thread(collect_diagnostic_snapshot, self.local_ip)
            await asyncio.to_thread(self._post_snapshot_sync, ticket_id, snap)
            logger.info("Posted diagnostic snapshot for ticket_id=%s", ticket_id)
        except Exception as exc:
            logger.warning("Failed to capture/post snapshot for ticket_id=%s: %s", ticket_id, exc)

    async def _run_and_post_playbook(self, run_id: int, playbook_key: str) -> None:
        try:
            result = await asyncio.to_thread(execute_whitelisted_playbook, run_id, playbook_key)
            await asyncio.to_thread(self._post_json_sync, self.remediation_result_url(run_id), result)
            logger.info("Posted remediation result run_id=%s status=%s", run_id, result.get("status"))
        except Exception as exc:
            logger.warning("Failed to execute/post remediation run_id=%s: %s", run_id, exc)

    def _capture_jpeg_frame(self, sct: mss.mss) -> bytes:
        monitors = sct.monitors
        idx = self.monitor_index if self.monitor_index < len(monitors) else 1
        mon = monitors[idx]
        self._mon_bounds = (
            int(mon["left"]),
            int(mon["top"]),
            max(1, int(mon["width"])),
            max(1, int(mon["height"])),
        )
        raw = sct.grab(mon)
        img = Image.frombytes("RGB", raw.size, raw.rgb)
        if self.scale < 0.99:
            target_w = max(320, int(img.width * self.scale))
            target_h = max(180, int(img.height * self.scale))
            img = img.resize((target_w, target_h), Image.Resampling.BILINEAR)
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=self.quality, optimize=False)
        return buf.getvalue()

    def _norm_to_screen(self, nx: float, ny: float) -> Tuple[int, int]:
        left, top, width, height = self._mon_bounds
        cx = max(0.0, min(1.0, float(nx)))
        cy = max(0.0, min(1.0, float(ny)))
        px = left + int(round(cx * (width - 1)))
        py = top + int(round(cy * (height - 1)))
        return px, py

    def _execute_input_sync(self, event: Dict[str, Any]) -> None:
        if not self.control_enabled:
            return
        etype = str(event.get("type") or "")
        try:
            if etype == "mouse_move":
                px, py = self._norm_to_screen(event.get("x", 0.5), event.get("y", 0.5))
                pyautogui.moveTo(px, py)
            elif etype == "mouse_click":
                px, py = self._norm_to_screen(event.get("x", 0.5), event.get("y", 0.5))
                btn = str(event.get("button") or "left")
                if btn not in ("left", "right", "middle"):
                    btn = "left"
                pyautogui.click(x=px, y=py, button=btn)
            elif etype == "mouse_double_click":
                px, py = self._norm_to_screen(event.get("x", 0.5), event.get("y", 0.5))
                btn = str(event.get("button") or "left")
                if btn not in ("left", "right", "middle"):
                    btn = "left"
                pyautogui.doubleClick(x=px, y=py, button=btn)
            elif etype == "mouse_scroll":
                if "x" in event and "y" in event:
                    px, py = self._norm_to_screen(event["x"], event["y"])
                    pyautogui.moveTo(px, py)
                delta = int(event.get("delta_y", event.get("delta", 0)))
                if delta != 0:
                    pyautogui.scroll(delta)
            elif etype == "key_press":
                mapped = _map_key(str(event.get("key") or ""))
                if mapped:
                    pyautogui.press(mapped)
            elif etype == "type_text":
                text = str(event.get("text") or "")
                if text:
                    pyautogui.write(text, interval=0.0)
            elif etype == "hotkey":
                raw_keys = event.get("keys") or []
                mapped_keys = [mk for k in raw_keys if (mk := _map_key(str(k)))]
                if mapped_keys:
                    pyautogui.hotkey(*mapped_keys)
        except pyautogui.FailSafeException:
            logger.warning("PyAutoGUI failsafe triggered (cursor hit screen corner) — disabling remote control.")
            self.control_enabled = False
        except Exception as exc:
            logger.warning("Input event %s failed: %s", etype, exc)

    async def _handle_message(self, raw: str, ws) -> None:
        try:
            event = json.loads(raw)
        except ValueError:
            return
        etype = str(event.get("type") or "")
        if etype == "start_stream":
            if "quality" in event:
                self.quality = max(20, min(95, int(event["quality"])))
            if "fps" in event:
                self.fps = max(1, min(20, int(event["fps"])))
            if "scale" in event:
                self.scale = max(0.35, min(1.0, float(event["scale"])))
            self.streaming = True
            logger.info("Streaming started (quality=%d, fps=%d, scale=%.2f)", self.quality, self.fps, self.scale)
        elif etype == "stop_stream":
            self.streaming = False
            self.control_enabled = False
            logger.info("Streaming stopped; returning to idle View-Only state.")
        elif etype == "set_control":
            self.control_enabled = bool(event.get("enabled", False))
            logger.info("Remote control toggled: %s", "ENABLED" if self.control_enabled else "VIEW-ONLY")
        elif etype == "set_quality":
            if "quality" in event:
                self.quality = max(20, min(95, int(event["quality"])))
            if "fps" in event:
                self.fps = max(1, min(20, int(event["fps"])))
            if "scale" in event:
                self.scale = max(0.35, min(1.0, float(event["scale"])))
        elif etype == "ping":
            await ws.send(json.dumps({"type": "pong"}))
        elif etype == "CAPTURE_SNAPSHOT":
            raw_tid = event.get("ticket_id")
            try:
                tid = int(raw_tid)
            except (TypeError, ValueError):
                return
            asyncio.create_task(self._capture_and_post_snapshot(tid))
        elif etype == "RUN_PLAYBOOK":
            raw_rid = event.get("run_id")
            pkey = str(event.get("playbook_key") or "").strip()
            try:
                rid = int(raw_rid)
            except (TypeError, ValueError):
                return
            asyncio.create_task(self._run_and_post_playbook(rid, pkey))
        elif etype in (
            "mouse_move",
            "mouse_click",
            "mouse_double_click",
            "mouse_scroll",
            "key_press",
            "type_text",
            "hotkey",
        ):
            await asyncio.to_thread(self._execute_input_sync, event)

    async def _stream_loop(self, ws) -> None:
        with mss.mss() as sct:
            while True:
                if not self.streaming:
                    await asyncio.sleep(0.15)
                    continue
                t0 = time.monotonic()
                try:
                    frame = await asyncio.to_thread(self._capture_jpeg_frame, sct)
                    await ws.send(frame)
                except websockets.ConnectionClosed:
                    break
                except Exception as exc:
                    logger.warning("Frame capture/send error: %s", exc)
                    await asyncio.sleep(0.3)
                    continue
                elapsed = time.monotonic() - t0
                interval = 1.0 / max(1, self.fps)
                if elapsed < interval:
                    await asyncio.sleep(interval - elapsed)

    async def _recv_loop(self, ws) -> None:
        async for msg in ws:
            if isinstance(msg, str):
                await self._handle_message(msg, ws)

    async def run_forever(self) -> None:
        backoff = 2.0
        while True:
            self.streaming = False
            self.control_enabled = False
            url = self.ws_url
            try:
                logger.info("Connecting to %s ...", url)
                async with websockets.connect(
                    url,
                    ping_interval=20,
                    ping_timeout=20,
                    max_size=8 * 1024 * 1024,
                ) as ws:
                    logger.info("Connected to NetTrack relay as %s", self.local_ip)
                    backoff = 2.0

                    # Send hardware & OS inventory snapshot immediately on connect
                    inv = await asyncio.to_thread(collect_inventory, self.local_ip)
                    await ws.send(json.dumps({"type": "inventory", "data": inv}))

                    recv_task = asyncio.create_task(self._recv_loop(ws))
                    stream_task = asyncio.create_task(self._stream_loop(ws))
                    done, pending = await asyncio.wait(
                        {recv_task, stream_task},
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for task in pending:
                        task.cancel()
                        try:
                            await task
                        except asyncio.CancelledError:
                            pass
                    for task in done:
                        exc = task.exception()
                        if exc and not isinstance(exc, websockets.ConnectionClosed):
                            logger.warning("Session loop ended with error: %s", exc)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("Connection to %s lost (%s); reconnecting in %.0fs...", url, exc, backoff)

            await asyncio.sleep(backoff)
            backoff = min(30.0, backoff * 1.5)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="NetTrack Live Remote Support & Inventory Client Agent")
    parser.add_argument(
        "--server",
        default=os.getenv("NETTRACK_SERVER", "127.0.0.1"),
        help="NetTrack server IP or hostname (default: NETTRACK_SERVER env or 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("NETTRACK_PORT", "8008")),
        help="NetTrack server port (default: 8008)",
    )
    parser.add_argument(
        "--ip",
        default=os.getenv("NETTRACK_LOCAL_IP", ""),
        help="Override local IP advertised to the relay (auto-detected by default)",
    )
    parser.add_argument("--fps", type=int, default=10, help="Target stream FPS (default: 10)")
    parser.add_argument("--quality", type=int, default=65, help="Initial JPEG quality 20-95 (default: 65)")
    parser.add_argument("--scale", type=float, default=0.75, help="Capture scale 0.35-1.0 (default: 0.75)")
    return parser.parse_args(argv)


def main() -> None:
    args = parse_args()
    agent = RemoteSupportAgent(
        server_host=args.server,
        server_port=args.port,
        local_ip=args.ip.strip() or None,
        default_fps=args.fps,
        default_quality=args.quality,
        default_scale=args.scale,
    )
    try:
        asyncio.run(agent.run_forever())
    except KeyboardInterrupt:
        logger.info("Agent stopped by user.")


if __name__ == "__main__":
    main()
