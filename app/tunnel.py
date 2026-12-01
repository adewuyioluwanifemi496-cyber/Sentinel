"""Tunnel Gateway: holds the persistent WebSocket from each Remote Access Agent and
forwards requests through it. In-memory registry => run a single instance."""
import asyncio
import base64
import uuid

from fastapi import WebSocket, WebSocketDisconnect

from .db import SessionLocal
from .models import Scheme, utcnow
from . import audit
from .security import hash_key


class TunnelError(Exception):
    pass


class TunnelConn:
    def __init__(self, ws: WebSocket, scheme_id: int):
        self.ws, self.scheme_id = ws, scheme_id
        self.pending: dict[str, asyncio.Future] = {}
        self._lock = asyncio.Lock()

    async def send(self, obj: dict):
        async with self._lock:
            await self.ws.send_json(obj)


def _lookup(key: str):
    with SessionLocal() as db:
        h = hash_key(key)
        s = db.query(Scheme).filter(Scheme.key_hash == h).first()
        if not s:
            old = db.query(Scheme).filter(Scheme.revoked_key_hash == h).first()
            if old:  # a revoked key is still being used -> surface it on the dashboard
                old.status = "Authentication Failed"
                db.commit()
            return None
        return {"id": s.id, "suspended": s.suspended, "tunnel_id": s.tunnel_id, "app_name": s.app_name}


def _audit(scheme_id: int, action: str, detail: str = ""):
    with SessionLocal() as db:
        s = db.get(Scheme, scheme_id)
        if s:
            audit.record(db, action, detail, scheme_id=scheme_id, user_id=s.user_id, actor="agent")


def set_tunnel_state(scheme_id: int, status: str, target=None, agent_version=None):
    with SessionLocal() as db:
        s = db.get(Scheme, scheme_id)
        if not s:
            return
        now = utcnow()
        s.tunnel_status = status
        if target:
            s.tunnel_target = target[:300]
        if agent_version:
            s.tunnel_agent_version = str(agent_version)[:40]
        if status == "Active":
            s.tunnel_last_seen = now
            s.tunnel_created = s.tunnel_created or now
            s.last_heartbeat = now  # the agent's heartbeat also proves the app side is alive
            if s.status in ("Pending", "Disconnected", "Authentication Failed") and not s.suspended:
                s.status = "Connected"
                s.last_connected = now
        db.commit()


class TunnelManager:
    def __init__(self):
        self.conns: dict[int, TunnelConn] = {}

    def is_active(self, scheme_id: int) -> bool:
        return scheme_id in self.conns

    async def serve(self, ws: WebSocket):
        await ws.accept()
        try:
            msg = await asyncio.wait_for(ws.receive_json(), 10)
        except Exception:
            await ws.close(code=4400)
            return
        info = None
        if isinstance(msg, dict) and msg.get("type") == "auth" and isinstance(msg.get("key"), str) and len(msg["key"]) == 40:
            info = await asyncio.to_thread(_lookup, msg["key"])
        if not info or info["suspended"]:
            await ws.send_json({"type": "error", "message": "Invalid, revoked or suspended connection key"})
            await ws.close(code=4401)
            return

        sid = info["id"]
        conn = TunnelConn(ws, sid)
        old = self.conns.get(sid)
        self.conns[sid] = conn
        if old:
            try:
                await old.ws.close(code=4001)
            except Exception:
                pass
        await asyncio.to_thread(set_tunnel_state, sid, "Active", msg.get("target"), msg.get("agent_version"))
        await asyncio.to_thread(_audit, sid, "Tunnel connected", f"target {msg.get('target')}, agent {msg.get('agent_version')}")
        from . import config
        await conn.send({"type": "ready", "app_name": info["app_name"],
                         "url": f"{config.PUBLIC_URL}/t/{info['tunnel_id']}/"})
        try:
            while True:
                m = await ws.receive_json()
                kind = m.get("type")
                if kind == "response":
                    fut = conn.pending.pop(m.get("id"), None)
                    if fut and not fut.done():
                        fut.set_result(m)
                elif kind == "heartbeat":
                    await asyncio.to_thread(set_tunnel_state, sid, "Active")
                    await conn.send({"type": "ack"})
        except (WebSocketDisconnect, RuntimeError, ValueError):
            pass
        finally:
            for fut in conn.pending.values():
                if not fut.done():
                    fut.set_exception(TunnelError("Tunnel closed"))
            if self.conns.get(sid) is conn:
                del self.conns[sid]
                await asyncio.to_thread(set_tunnel_state, sid, "Disconnected")
                await asyncio.to_thread(_audit, sid, "Tunnel disconnected")

    async def forward(self, scheme_id: int, method: str, path: str, headers=None, body: bytes = b"", timeout: float = 30):
        conn = self.conns.get(scheme_id)
        if not conn:
            raise TunnelError("Tunnel is not connected. Is sentinel_agent.py running?")
        rid = uuid.uuid4().hex
        fut = asyncio.get_running_loop().create_future()
        conn.pending[rid] = fut
        try:
            await conn.send({"type": "request", "id": rid, "method": method, "path": path,
                             "headers": headers or {}, "body": base64.b64encode(body).decode()})
            m = await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            raise TunnelError("Tunnel request timed out")
        except Exception as e:
            if isinstance(e, TunnelError):
                raise
            raise TunnelError(f"Tunnel send failed: {type(e).__name__}")
        finally:
            conn.pending.pop(rid, None)
        if m.get("error"):
            raise TunnelError(m["error"])
        return m["status"], m.get("headers", {}), base64.b64decode(m.get("body", ""))

    async def disconnect(self, scheme_id: int):
        conn = self.conns.get(scheme_id)
        if conn:
            try:
                await conn.ws.close(code=4000)
            except Exception:
                pass
