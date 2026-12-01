"""Public side of the Tunnel Gateway: agent WebSocket + authenticated request proxy."""
import asyncio
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request, WebSocket
from fastapi.responses import PlainTextResponse, RedirectResponse, Response

from .db import SessionLocal
from .models import Scheme
from .security import read_session, verify_worker_token
from .tunnel import TunnelError

router = APIRouter()
MAX_BODY = 5 * 1024 * 1024
PASS_HEADERS = {"content-type", "accept", "accept-language", "authorization"}


@router.websocket("/tunnel/connect")
async def tunnel_connect(ws: WebSocket):
    await ws.app.state.tunnels.serve(ws)


def _scheme_by_tunnel(tunnel_id: str):
    with SessionLocal() as db:
        return db.query(Scheme).filter(Scheme.tunnel_id == tunnel_id).first()


@router.get("/t/{tunnel_id}")
def tunnel_root(tunnel_id: str):
    return RedirectResponse(f"/t/{tunnel_id}/")


@router.api_route("/t/{tunnel_id}/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
async def tunnel_proxy(tunnel_id: str, path: str, request: Request):
    s = await asyncio.to_thread(_scheme_by_tunnel, tunnel_id)
    if not s:
        raise HTTPException(404)
    token = request.headers.get("x-sentinel-worker-token")
    allowed = bool(token) and verify_worker_token(token, tunnel_id)
    if not allowed:  # the account owner may browse their own tunnel with their dashboard session
        allowed = read_session(request.cookies.get("sentinel_session")) == s.user_id
    if not allowed:
        raise HTTPException(401, "Tunnel access needs a Sentinel worker token or the owner's login")
    if int(request.headers.get("content-length") or 0) > MAX_BODY:
        raise HTTPException(413)
    body = await request.body()
    target = "/" + quote(path, safe="/@:,;=+$-_.!~*'()")
    if request.url.query:
        target += "?" + request.url.query
    headers = {k: v for k, v in request.headers.items() if k.lower() in PASS_HEADERS}
    try:
        status, hdrs, content = await request.app.state.tunnels.forward(s.id, request.method, target, headers, body)
    except TunnelError as e:
        return PlainTextResponse(str(e), status_code=502)
    hdrs = {k: v for k, v in hdrs.items() if k.lower() not in ("set-cookie", "content-security-policy")}
    # Tunnelled pages are untrusted: sandbox them so they can't touch the dashboard's origin.
    hdrs["Content-Security-Policy"] = "sandbox allow-scripts allow-forms allow-popups"
    return Response(content=content, status_code=status, headers=hdrs)
