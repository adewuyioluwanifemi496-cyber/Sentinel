"""Application-to-Sentinel API (used by the SDK). Auth = the 40-char connection key."""
import hashlib
import json
import re
import time
from collections import defaultdict, deque

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from . import alerts, audit, incidents
from .db import get_db
from .models import LogEntry, Scheme, utcnow
from .security import hash_key, redact, redact_str

router = APIRouter(prefix="/api/v1")
LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
_hits: dict[str, deque] = defaultdict(deque)


def _rate_limit(key_hash: str, limit: int = 1200, window: int = 60):
    now = time.time()
    q = _hits[key_hash]
    while q and q[0] < now - window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(429, "Rate limit exceeded")
    q.append(now)


def scheme_from_key(request: Request, db: Session = Depends(get_db)) -> Scheme:
    auth = request.headers.get("authorization", "")
    key = auth[7:].strip() if auth.lower().startswith("bearer ") else request.headers.get("x-sentinel-key", "")
    if len(key) != 40:
        raise HTTPException(401, "Invalid connection key")
    h = hash_key(key)
    _rate_limit(h)
    s = db.query(Scheme).filter(Scheme.key_hash == h).first()
    if not s:
        old = db.query(Scheme).filter(Scheme.revoked_key_hash == h).first()
        if old:
            if old.status != "Authentication Failed":
                audit.record(db, "Revoked key used", "A connection attempt used a key that was regenerated",
                             scheme_id=old.id, user_id=old.user_id, actor="unknown client")
            old.status = "Authentication Failed"
            db.commit()
        raise HTTPException(401, "Invalid or revoked connection key")
    if s.suspended:
        raise HTTPException(403, "This connection is suspended")
    return s


def _mark_alive(db: Session, s: Scheme, bg: BackgroundTasks):
    s.status, s.last_heartbeat = "Connected", utcnow()
    db.commit()
    inc = incidents.resolve(db, s.id, f"hb:{s.id}", "Heartbeat resumed")
    if inc:
        bg.add_task(alerts.dispatch, alerts.collect(db, s), alerts.payload(s, inc, "resolved"))


class ConnectIn(BaseModel):
    app_identity: str | None = Field(None, max_length=200)
    sdk_version: str | None = Field(None, max_length=40)
    heartbeat_interval: int | None = Field(None, ge=5, le=3600)


class LogIn(BaseModel):
    level: str = "INFO"
    message: str = Field("", max_length=4000)
    metadata: dict | None = None
    correlation_id: str | None = Field(None, max_length=100)


class LogsIn(BaseModel):
    logs: list[LogIn] = Field(max_length=200)


@router.post("/connect")
def connect(body: ConnectIn, bg: BackgroundTasks, s: Scheme = Depends(scheme_from_key), db: Session = Depends(get_db)):
    s.app_identity, s.sdk_version = body.app_identity, body.sdk_version
    if body.heartbeat_interval:
        s.heartbeat_interval = body.heartbeat_interval
    s.last_connected = utcnow()
    _mark_alive(db, s, bg)
    audit.record(db, "SDK connected", f"{body.app_identity or 'unknown app'}, SDK {body.sdk_version or '?'}",
                 scheme_id=s.id, user_id=s.user_id, actor="sdk")
    return {"status": "connected", "scheme": s.name, "environment": s.environment, "heartbeat_interval": s.heartbeat_interval}


@router.post("/heartbeat")
def heartbeat(bg: BackgroundTasks, s: Scheme = Depends(scheme_from_key), db: Session = Depends(get_db)):
    _mark_alive(db, s, bg)
    return {"ok": True}


@router.post("/logs")
def ingest(body: LogsIn, bg: BackgroundTasks, s: Scheme = Depends(scheme_from_key), db: Session = Depends(get_db)):
    chans = None
    for item in body.logs:
        level = item.level.upper() if item.level.upper() in LEVELS else "INFO"
        message = redact_str(item.message)
        meta = json.dumps(redact(item.metadata))[:8000] if item.metadata else None
        db.add(LogEntry(scheme_id=s.id, level=level, message=message, meta=meta, correlation_id=item.correlation_id))
        if level in ("ERROR", "CRITICAL"):
            # Error grouping: same message shape (digits ignored) -> same incident.
            fp = "log:" + hashlib.sha1(re.sub(r"\d+", "#", message)[:200].encode()).hexdigest()[:16]
            inc, new = incidents.open_or_update(db, s.id, fp, f"{level}: {message[:150]}",
                                                "Critical" if level == "CRITICAL" else "Warning")
            if new:
                chans = chans if chans is not None else alerts.collect(db, s)
                bg.add_task(alerts.dispatch, chans, alerts.payload(s, inc, "opened"))
    db.commit()
    return {"accepted": len(body.logs)}
