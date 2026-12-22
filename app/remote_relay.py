"""IP-keyed asyncio WebSocket relay manager for Built-in Live Remote Support & Inventory Agent.

Tracks outbound Python client agents (`/ws/agent/{ip_address}`) and browser
viewers (`/ws/viewer/{ip_address}`):
  - Automatically sends `start_stream` when the first viewer opens for an IP.
  - Automatically sends `stop_stream` (and resets control to View-Only) when the last viewer closes.
  - Broadcasts binary JPEG frames from the agent to all connected viewers.
  - Relays normalized mouse/keyboard/control/quality JSON events to the agent
    with server-side view-only enforcement.
"""

import asyncio
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from fastapi import WebSocket


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


INPUT_CONTROL_EVENTS: Set[str] = {
    "mouse_move",
    "mouse_click",
    "mouse_double_click",
    "mouse_scroll",
    "key_press",
    "type_text",
    "hotkey",
}

ALLOWED_VIEWER_EVENTS: Set[str] = INPUT_CONTROL_EVENTS | {
    "set_control",
    "set_quality",
}


@dataclass
class AgentConnection:
    ip_address: str
    websocket: WebSocket
    hostname: str = ""
    connected_at: datetime = field(default_factory=_utcnow)
    last_seen: datetime = field(default_factory=_utcnow)
    inventory: Dict[str, Any] = field(default_factory=dict)
    streaming: bool = False
    control_enabled: bool = False
    quality: int = 65
    fps: int = 10
    scale: float = 0.75
    last_frame: Optional[bytes] = None
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class RemoteRelayManager:
    """Tracks connected client agents and browser viewers keyed by IP address."""

    def __init__(self) -> None:
        self._agents: Dict[str, AgentConnection] = {}
        self._viewers: Dict[str, Set[WebSocket]] = {}
        self._lock = asyncio.Lock()

    @staticmethod
    def _norm_ip(ip_address: str) -> str:
        clean = (ip_address or "").strip()
        if clean == "::1":
            return "127.0.0.1"
        if clean.startswith("::ffff:"):
            return clean[7:]
        return clean

    async def connect_agent(
        self,
        ip_address: str,
        websocket: WebSocket,
        hostname: str = "",
    ) -> AgentConnection:
        ip = self._norm_ip(ip_address)
        old_ws: Optional[WebSocket] = None
        has_viewers = False

        async with self._lock:
            old = self._agents.get(ip)
            if old is not None and old.websocket is not websocket:
                old_ws = old.websocket
            conn = AgentConnection(
                ip_address=ip,
                websocket=websocket,
                hostname=hostname or (old.hostname if old else ""),
                inventory=dict(old.inventory) if old else {},
                quality=old.quality if old else 65,
                fps=old.fps if old else 10,
                scale=old.scale if old else 0.75,
            )
            self._agents[ip] = conn
            has_viewers = bool(self._viewers.get(ip))

        if old_ws is not None:
            try:
                await old_ws.close(code=1000, reason="Replaced by newer agent connection")
            except Exception:
                pass

        if has_viewers:
            await self._broadcast_json(
                ip,
                {
                    "type": "agent_online",
                    "ip_address": ip,
                    "hostname": conn.hostname or ip,
                    "control_enabled": conn.control_enabled,
                    "quality": conn.quality,
                    "inventory": conn.inventory,
                },
            )
            conn.streaming = True
            await self._send_to_agent(
                conn,
                {
                    "type": "start_stream",
                    "quality": conn.quality,
                    "fps": conn.fps,
                    "scale": conn.scale,
                },
            )

        return conn

    async def disconnect_agent(self, ip_address: str, websocket: WebSocket) -> None:
        ip = self._norm_ip(ip_address)
        removed = False
        async with self._lock:
            curr = self._agents.get(ip)
            if curr is not None and curr.websocket is websocket:
                self._agents.pop(ip, None)
                removed = True

        if removed:
            await self._broadcast_json(
                ip,
                {
                    "type": "agent_offline",
                    "ip_address": ip,
                    "message": "Client agent disconnected.",
                },
            )

    async def connect_viewer(self, ip_address: str, websocket: WebSocket) -> bool:
        ip = self._norm_ip(ip_address)
        start_agent: Optional[AgentConnection] = None
        cached_frame: Optional[bytes] = None

        async with self._lock:
            viewers = self._viewers.setdefault(ip, set())
            viewers.add(websocket)
            agent = self._agents.get(ip)
            if agent is not None:
                cached_frame = agent.last_frame
                agent.streaming = True
                start_agent = agent

        if agent is not None:
            await self._safe_send_json(
                websocket,
                {
                    "type": "agent_online",
                    "ip_address": ip,
                    "hostname": agent.hostname or ip,
                    "control_enabled": agent.control_enabled,
                    "quality": agent.quality,
                    "inventory": agent.inventory,
                },
            )
            if cached_frame:
                try:
                    await websocket.send_bytes(cached_frame)
                except Exception:
                    pass
            if start_agent is not None:
                await self._send_to_agent(
                    start_agent,
                    {
                        "type": "start_stream",
                        "quality": start_agent.quality,
                        "fps": start_agent.fps,
                        "scale": start_agent.scale,
                    },
                )
            return True

        await self._safe_send_json(
            websocket,
            {
                "type": "waiting_for_agent",
                "ip_address": ip,
                "message": f"Waiting for client agent on {ip} to connect...",
            },
        )
        return False

    async def disconnect_viewer(self, ip_address: str, websocket: WebSocket) -> None:
        ip = self._norm_ip(ip_address)
        stop_agent: Optional[AgentConnection] = None

        async with self._lock:
            viewers = self._viewers.get(ip)
            if viewers is not None:
                viewers.discard(websocket)
                if not viewers:
                    self._viewers.pop(ip, None)
                    agent = self._agents.get(ip)
                    if agent is not None:
                        agent.streaming = False
                        agent.control_enabled = False
                        agent.last_frame = None
                        stop_agent = agent

        if stop_agent is not None:
            await self._send_to_agent(stop_agent, {"type": "set_control", "enabled": False})
            await self._send_to_agent(stop_agent, {"type": "stop_stream"})

    async def broadcast_frame(self, ip_address: str, frame_bytes: bytes) -> None:
        ip = self._norm_ip(ip_address)
        async with self._lock:
            agent = self._agents.get(ip)
            if agent is not None:
                agent.last_frame = frame_bytes
                agent.last_seen = _utcnow()
            viewers = list(self._viewers.get(ip, ()))

        if not viewers:
            return

        dead: List[WebSocket] = []
        for vw in viewers:
            try:
                await asyncio.wait_for(vw.send_bytes(frame_bytes), timeout=1.5)
            except Exception:
                dead.append(vw)

        for vw in dead:
            await self.disconnect_viewer(ip, vw)

    async def update_inventory(self, ip_address: str, inventory: Dict[str, Any]) -> None:
        ip = self._norm_ip(ip_address)
        async with self._lock:
            agent = self._agents.get(ip)
            if agent is not None:
                agent.inventory = dict(inventory)
                if inventory.get("hostname"):
                    agent.hostname = str(inventory["hostname"])
                agent.last_seen = _utcnow()

        await self._broadcast_json(
            ip,
            {
                "type": "inventory",
                "ip_address": ip,
                "data": inventory,
            },
        )

    async def broadcast_agent_status(self, ip_address: str, payload: Dict[str, Any]) -> None:
        ip = self._norm_ip(ip_address)
        async with self._lock:
            agent = self._agents.get(ip)
            if agent is not None:
                agent.last_seen = _utcnow()
        await self._broadcast_json(ip, payload)

    async def send_control_event(self, ip_address: str, event: Dict[str, Any]) -> bool:
        """Relay normalized mouse/keyboard/control/quality JSON events to the target agent."""
        ip = self._norm_ip(ip_address)
        event_type = str(event.get("type") or "").strip()
        if event_type not in ALLOWED_VIEWER_EVENTS:
            return False

        async with self._lock:
            agent = self._agents.get(ip)
            if agent is None:
                return False

            if event_type == "set_control":
                enabled = bool(event.get("enabled", False))
                agent.control_enabled = enabled
                outbound = {"type": "set_control", "enabled": enabled}
                notify_control = True
            elif event_type == "set_quality":
                try:
                    q = max(20, min(95, int(event.get("quality", agent.quality))))
                except (TypeError, ValueError):
                    q = agent.quality
                agent.quality = q
                outbound = {"type": "set_quality", "quality": q}
                if "fps" in event:
                    try:
                        agent.fps = max(1, min(20, int(event["fps"])))
                        outbound["fps"] = agent.fps
                    except (TypeError, ValueError):
                        pass
                if "scale" in event:
                    try:
                        agent.scale = max(0.35, min(1.0, float(event["scale"])))
                        outbound["scale"] = agent.scale
                    except (TypeError, ValueError):
                        pass
                notify_control = False
            else:
                # Server-side View-Only guard for mouse & keyboard input events
                if not agent.control_enabled:
                    return False
                outbound = dict(event)
                notify_control = False

        sent = await self._send_to_agent(agent, outbound)
        if notify_control:
            await self._broadcast_json(
                ip,
                {
                    "type": "control_state",
                    "ip_address": ip,
                    "enabled": agent.control_enabled,
                },
            )
        return sent

    async def _send_to_agent(self, conn: AgentConnection, message: Dict[str, Any]) -> bool:
        try:
            async with conn.send_lock:
                await conn.websocket.send_text(json.dumps(message))
            return True
        except Exception:
            return False

    async def _safe_send_json(self, websocket: WebSocket, payload: Dict[str, Any]) -> bool:
        try:
            await websocket.send_text(json.dumps(payload))
            return True
        except Exception:
            return False

    async def _broadcast_json(self, ip: str, payload: Dict[str, Any]) -> None:
        async with self._lock:
            viewers = list(self._viewers.get(ip, ()))
        if not viewers:
            return
        text = json.dumps(payload)
        dead: List[WebSocket] = []
        for vw in viewers:
            try:
                await vw.send_text(text)
            except Exception:
                dead.append(vw)
        for vw in dead:
            await self.disconnect_viewer(ip, vw)

    def get_online_agents(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for ip, conn in sorted(self._agents.items()):
            out.append(
                {
                    "ip_address": ip,
                    "hostname": conn.hostname or ip,
                    "connected_at": conn.connected_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "last_seen": conn.last_seen.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "streaming": conn.streaming,
                    "control_enabled": conn.control_enabled,
                    "quality": conn.quality,
                    "viewers": len(self._viewers.get(ip, ())),
                    "inventory": conn.inventory,
                }
            )
        return out

    def is_online(self, ip_address: str) -> bool:
        return self._norm_ip(ip_address) in self._agents

    def online_ips(self) -> Set[str]:
        return set(self._agents.keys())

    async def send_command_to_agent(self, ip_address: str, message: Dict[str, Any]) -> bool:
        """Send an arbitrary JSON command to a connected IP-keyed agent."""
        ip = self._norm_ip(ip_address)
        async with self._lock:
            agent = self._agents.get(ip)
        if agent is None:
            return False
        return await self._send_to_agent(agent, message)


relay = RemoteRelayManager()
