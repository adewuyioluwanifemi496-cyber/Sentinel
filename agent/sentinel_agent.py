#!/usr/bin/env python3
"""Sentinel Remote Access Agent.

Drop this file next to an existing app and run it. It opens an OUTBOUND encrypted WebSocket to
Sentinel's Tunnel Gateway and forwards Sentinel's test traffic to ONE local target. No inbound
ports are opened and the app's code does not change.

    pip install websockets httpx
    export SENTINEL_CONNECTION_KEY=<40-char key>
    export SENTINEL_URL=https://your-sentinel.onrender.com
    export SENTINEL_TARGET=http://127.0.0.1:5000
    python sentinel_agent.py

Optional: SENTINEL_ALLOW_PATHS=/api,/health   SENTINEL_ALLOW_METHODS=GET,POST
Or from inside your app:  import sentinel_agent; sentinel_agent.start_background()
"""
import asyncio
import base64
import json
import os
import sys
import threading
from urllib.parse import unquote, urlsplit

import httpx
import websockets

__version__ = "1.0.0"
MAX_BODY = 5 * 1024 * 1024
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "content-length", "content-encoding", "host"}


class AuthError(Exception):
    pass


class Config:
    def __init__(self):
        self.key = os.getenv("SENTINEL_CONNECTION_KEY", "").strip()
        self.url = os.getenv("SENTINEL_URL", "").strip().rstrip("/")
        self.target = os.getenv("SENTINEL_TARGET", "http://127.0.0.1:5000").strip().rstrip("/")
        self.methods = {m.strip().upper() for m in os.getenv(
            "SENTINEL_ALLOW_METHODS", "GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS").split(",") if m.strip()}
        self.allow_paths = [p.strip() for p in os.getenv("SENTINEL_ALLOW_PATHS", "").split(",") if p.strip()]
        if len(self.key) != 40:
            raise ValueError("SENTINEL_CONNECTION_KEY must be the 40-character key from your Testing Scheme")
        if not self.url.startswith(("http://", "https://")):
            raise ValueError("SENTINEL_URL must start with http:// or https://")
        if not self.target.startswith(("http://", "https://")):
            raise ValueError("SENTINEL_TARGET must start with http:// or https://")
        self.ws_url = self.url.replace("https://", "wss://", 1).replace("http://", "ws://", 1) + "/tunnel/connect"


def safe_path(p: str) -> bool:
    """Only plain origin-relative paths may be forwarded: no absolute URLs, no '//host', no '..'."""
    if not p.startswith("/") or p.startswith("//") or "\\" in p:
        return False
    parts = urlsplit(p)
    if parts.scheme or parts.netloc:
        return False
    return ".." not in unquote(parts.path).split("/")


async def _handle(ws, lock, client, cfg, msg):
    rid = msg.get("id")

    async def reply(**kw):
        async with lock:
            await ws.send(json.dumps({"type": "response", "id": rid, **kw}))

    method, path = str(msg.get("method", "GET")).upper(), str(msg.get("path", "/"))
    if method not in cfg.methods:
        return await reply(error=f"Method {method} is not allowed by the agent")
    if not safe_path(path):
        return await reply(error="Path rejected by the agent")
    if cfg.allow_paths and not any(urlsplit(path).path.startswith(p) for p in cfg.allow_paths):
        return await reply(error="Path is not in SENTINEL_ALLOW_PATHS")
    headers = {k: v for k, v in (msg.get("headers") or {}).items()
               if k.lower() not in HOP and not k.lower().startswith("x-sentinel")}
    try:
        body = base64.b64decode(msg.get("body") or "")
        r = await client.request(method, path, headers=headers, content=body or None)
    except httpx.HTTPError as e:
        return await reply(error=f"Local app unreachable ({type(e).__name__})")
    if len(r.content) > MAX_BODY:
        return await reply(error="Response too large for the tunnel")
    await reply(status=r.status_code, body=base64.b64encode(r.content).decode(),
                headers={k: v for k, v in r.headers.items() if k.lower() not in HOP})


async def _session(cfg, client):
    async with websockets.connect(cfg.ws_url, max_size=16 * 1024 * 1024, ping_interval=20, ping_timeout=20) as ws:
        await ws.send(json.dumps({"type": "auth", "key": cfg.key, "target": cfg.target, "agent_version": __version__}))
        ready = json.loads(await asyncio.wait_for(ws.recv(), 15))
        if ready.get("type") != "ready":
            raise AuthError(ready.get("message", "Authentication failed"))
        print("SENTINEL REMOTE ACCESS AGENT\n"
              f"Application: {ready.get('app_name')}\nLocal Target: {cfg.target}\n"
              "Authentication: Successful\nTunnel: Established\nConnection: Active\n"
              f"Remote Access URL: {ready.get('url')}", flush=True)
        lock, tasks = asyncio.Lock(), set()

        async def beat():
            while True:
                await asyncio.sleep(20)
                async with lock:
                    await ws.send(json.dumps({"type": "heartbeat"}))

        hb = asyncio.create_task(beat())
        try:
            async for raw in ws:
                msg = json.loads(raw)
                if msg.get("type") == "request":
                    t = asyncio.create_task(_handle(ws, lock, client, cfg, msg))
                    tasks.add(t)
                    t.add_done_callback(tasks.discard)
        finally:
            hb.cancel()
            for t in tasks:
                t.cancel()


async def run(cfg):
    backoff = 1
    async with httpx.AsyncClient(base_url=cfg.target, follow_redirects=False, timeout=25) as client:
        while True:
            try:
                await _session(cfg, client)
                backoff = 1
            except AuthError:
                raise
            except (OSError, asyncio.TimeoutError, websockets.WebSocketException) as e:
                print(f"Tunnel connection lost ({type(e).__name__}); retrying in {backoff}s", flush=True)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30)


def start_background():
    """Run the agent in a daemon thread inside your own app process."""
    cfg = Config()

    def _go():
        try:
            asyncio.run(run(cfg))
        except AuthError as e:
            print(f"Sentinel agent stopped: {e}", flush=True)

    t = threading.Thread(target=_go, daemon=True, name="sentinel-agent")
    t.start()
    return t


def main():
    try:
        cfg = Config()
        asyncio.run(run(cfg))
    except ValueError as e:
        sys.exit(f"Sentinel agent: {e}")
    except AuthError as e:
        sys.exit(f"Sentinel agent stopped: {e}. Regenerate the key in the dashboard if it was revoked.")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
