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
import platform
import socket
import sys
import time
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
        self._mon_bounds: Tuple[int, int, int, int] = (0, 0, 1920, 1080)

    @property
    def ws_url(self) -> str:
        return f"ws://{self.server_host}:{self.server_port}/ws/agent/{self.local_ip}"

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
