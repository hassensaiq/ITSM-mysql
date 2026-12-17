"""In-memory asyncio WebSocket relay hub for NetTrack Live Remote Screen.

Bridges outbound native Windows PC agents (`/ws/remote/agent`) with authenticated
in-browser IT admin viewers (`/ws/remote/viewer/{device_id}`):
  - Zero inbound firewall ports required on target PCs.
  - Agents sit at ~0% CPU when no viewer is connected; streaming starts on-demand
    when an admin opens `/devices/{id}/remote` and stops immediately on disconnect.
  - Enforces server-side view-only mode and notifies viewers of agent state changes.
"""

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from typing import Dict, List, Optional, Set

from fastapi import WebSocket


@dataclass
class AgentSession:
    device_id: int
    hostname: str
    ip_address: str
    logged_in_user: str
    websocket: WebSocket
    monitors: int = 1
    connected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    viewers: Dict[WebSocket, dict] = field(default_factory=dict)
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    last_frame: Optional[bytes] = None


class RemoteScreenHub:
    def __init__(self) -> None:
        self._agents: Dict[int, AgentSession] = {}
        self._lock = asyncio.Lock()

    async def register_agent(
        self,
        device_id: int,
        hostname: str,
        ip_address: str,
        logged_in_user: str,
        websocket: WebSocket,
        monitors: int = 1,
    ) -> AgentSession:
        async with self._lock:
            old = self._agents.get(device_id)
            session = AgentSession(
                device_id=device_id,
                hostname=hostname,
                ip_address=ip_address,
                logged_in_user=logged_in_user,
                websocket=websocket,
                monitors=max(1, monitors),
            )
            if old is not None:
                # Preserve any waiting/active viewers seamlessly across agent reconnect
                session.viewers = dict(old.viewers)
                try:
                    await old.websocket.close(code=1000, reason="Replaced by newer agent connection")
                except Exception:
                    pass
            self._agents[device_id] = session

        # Notify already-waiting viewers & kick off streaming if any viewer is attached
        if session.viewers:
            await self._broadcast_status(session, "agent_online", {"monitors": session.monitors, "user": session.logged_in_user})
            first_cfg = next(iter(session.viewers.values()))
            await self.send_to_agent(
                session,
                {
                    "type": "start",
                    "fps": first_cfg.get("fps", 10),
                    "quality": first_cfg.get("quality", 65),
                    "scale": first_cfg.get("scale", 0.75),
                    "monitor": first_cfg.get("monitor", 0),
                    "require_consent": first_cfg.get("require_consent", False),
                },
            )
        return session

    async def unregister_agent(self, device_id: int, websocket: WebSocket) -> None:
        async with self._lock:
            session = self._agents.get(device_id)
            if session is None or session.websocket is not websocket:
                return
            self._agents.pop(device_id, None)
            viewers = list(session.viewers.keys())

        payload = json.dumps({"type": "agent_offline", "message": "Remote agent disconnected."})
        for vw in viewers:
            try:
                await vw.send_text(payload)
            except Exception:
                pass

    async def attach_viewer(
        self,
        device_id: int,
        viewer_ws: WebSocket,
        view_only: bool = False,
        fps: int = 10,
        quality: int = 65,
        scale: float = 0.75,
        monitor: int = 0,
        require_consent: bool = False,
    ) -> Optional[AgentSession]:
        async with self._lock:
            session = self._agents.get(device_id)
            if session is None:
                return None
            was_empty = len(session.viewers) == 0
            session.viewers[viewer_ws] = {
                "view_only": view_only,
                "fps": fps,
                "quality": quality,
                "scale": scale,
                "monitor": monitor,
                "require_consent": require_consent,
            }

        await viewer_ws.send_text(
            json.dumps(
                {
                    "type": "agent_online",
                    "hostname": session.hostname,
                    "ip_address": session.ip_address,
                    "user": session.logged_in_user,
                    "monitors": session.monitors,
                }
            )
        )
        if session.last_frame:
            try:
                await viewer_ws.send_bytes(session.last_frame)
            except Exception:
                pass

        # Always send idempotent 'start' when a viewer attaches so rapid tab close/reopen
        # never gets stuck behind a racing 'stop' from a previous viewer disconnect.
        await self.send_to_agent(
            session,
            {
                "type": "start",
                "fps": fps,
                "quality": quality,
                "scale": scale,
                "monitor": monitor,
                "require_consent": require_consent,
            },
        )
        return session

    async def detach_viewer(self, device_id: int, viewer_ws: WebSocket) -> None:
        stop_session: Optional[AgentSession] = None
        async with self._lock:
            session = self._agents.get(device_id)
            if session is None:
                return
            session.viewers.pop(viewer_ws, None)
            if not session.viewers:
                session.last_frame = None
                stop_session = session

        if stop_session is not None:
            await self.send_to_agent(stop_session, {"type": "stop"})

    async def update_viewer_opts(self, device_id: int, viewer_ws: WebSocket, **updates) -> Optional[AgentSession]:
        async with self._lock:
            session = self._agents.get(device_id)
            if session is None or viewer_ws not in session.viewers:
                return None
            session.viewers[viewer_ws].update(updates)
            return session

    def is_viewer_view_only(self, device_id: int, viewer_ws: WebSocket) -> bool:
        session = self._agents.get(device_id)
        if not session or viewer_ws not in session.viewers:
            return True
        return bool(session.viewers[viewer_ws].get("view_only", False))

    async def send_to_agent(self, session: AgentSession, message: dict) -> bool:
        try:
            async with session.send_lock:
                await session.websocket.send_text(json.dumps(message))
            return True
        except Exception:
            return False

    async def relay_frame(self, session: AgentSession, frame_bytes: bytes) -> None:
        session.last_frame = frame_bytes
        viewers = list(session.viewers.keys())
        if not viewers:
            return
        dead: List[WebSocket] = []
        for vw in viewers:
            try:
                await asyncio.wait_for(vw.send_bytes(frame_bytes), timeout=1.5)
            except Exception:
                dead.append(vw)
        for vw in dead:
            await self.detach_viewer(session.device_id, vw)

    async def relay_agent_event(self, session: AgentSession, payload_text: str) -> None:
        try:
            data = json.loads(payload_text)
            if data.get("type") == "hello" and isinstance(data.get("monitors"), int):
                session.monitors = max(1, data["monitors"])
        except ValueError:
            pass
        viewers = list(session.viewers.keys())
        for vw in viewers:
            try:
                await vw.send_text(payload_text)
            except Exception:
                pass

    async def _broadcast_status(self, session: AgentSession, event_type: str, extra: Optional[dict] = None) -> None:
        msg = {"type": event_type, "hostname": session.hostname, "ip_address": session.ip_address}
        if extra:
            msg.update(extra)
        text = json.dumps(msg)
        for vw in list(session.viewers.keys()):
            try:
                await vw.send_text(text)
            except Exception:
                pass

    def get_agent(self, device_id: int) -> Optional[AgentSession]:
        return self._agents.get(device_id)

    def get_agent_by_ip(self, ip_address: str) -> Optional[AgentSession]:
        clean = (ip_address or "").strip()
        for s in self._agents.values():
            if s.ip_address == clean:
                return s
        return None

    def online_device_ids(self) -> Set[int]:
        return set(self._agents.keys())

    def online_ips(self) -> Set[str]:
        return {s.ip_address for s in self._agents.values() if s.ip_address}

    def summary_list(self) -> List[dict]:
        out = []
        for dev_id, s in self._agents.items():
            out.append(
                {
                    "device_id": dev_id,
                    "hostname": s.hostname,
                    "ip_address": s.ip_address,
                    "user": s.logged_in_user,
                    "monitors": s.monitors,
                    "viewers": len(s.viewers),
                    "connected_at": s.connected_at.strftime("%Y-%m-%d %H:%M UTC"),
                }
            )
        return out


remote_hub = RemoteScreenHub()
