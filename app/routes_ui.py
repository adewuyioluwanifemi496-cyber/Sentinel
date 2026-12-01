"""Customer dashboard (server-rendered)."""
import asyncio
import csv
import io
import json
import time
from collections import defaultdict, deque
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from . import audit, checks, config, scheduler
from .db import SessionLocal, get_db
from .models import (Activity, AlertChannel, CheckResult, Incident, LogEntry, Monitor, Scheme, User, utcnow)
from .netsafety import validate_public_url
from .security import (generate_key, hash_key, hash_password, make_session, read_session, verify_password)
from .templating import templates

router = APIRouter()
ROOT = Path(__file__).resolve().parent.parent
DOWNLOADS = {"sentinel_agent.py": ROOT / "agent" / "sentinel_agent.py",
             "sentinel.py": ROOT / "sdk" / "python" / "sentinel.py",
             "sentinel.mjs": ROOT / "sdk" / "js" / "sentinel.mjs"}
_attempts: dict[str, deque] = defaultdict(deque)


# ---- helpers ---------------------------------------------------------------
def get_user(request: Request, db: Session = Depends(get_db)) -> User:
    uid = read_session(request.cookies.get("sentinel_session"))
    user = db.get(User, uid) if uid else None
    if not user:
        raise HTTPException(303, headers={"Location": "/login"})
    return user


def own_scheme(db: Session, user: User, sid: int) -> Scheme:
    s = db.get(Scheme, sid)
    if not s or s.user_id != user.id:
        raise HTTPException(404)
    return s


def effective(db: Session, s: Scheme) -> str:
    """One honest status for the header, whether the app is watched by URL, SDK or tunnel."""
    if s.suspended:
        return "Suspended"
    if s.status == "Authentication Failed":
        return "Authentication failed"
    sev = [x for (x,) in db.query(Incident.severity).filter(Incident.scheme_id == s.id, Incident.status != "Resolved")]
    if "Critical" in sev:
        return "Down"
    if s.status == "Disconnected":
        return "Disconnected"
    if sev:
        return "Degraded"
    if db.query(Monitor.id).filter(Monitor.scheme_id == s.id, Monitor.last_run.isnot(None)).first():
        return "Healthy"
    if s.status == "Connected":
        return "Connected"
    return "Waiting"


def spark(vals, w=160, h=28):
    vals = [v for v in vals if v is not None]
    if len(vals) < 2:
        return ""
    lo, hi = min(vals), max(vals)
    span = (hi - lo) or 1
    return " ".join(f"{i * w / (len(vals) - 1):.1f},{h - 2 - (v - lo) * (h - 4) / span:.1f}" for i, v in enumerate(vals))


def _rail(user):
    with SessionLocal() as db:
        return [(s.id, s.name, effective(db, s)) for s in db.query(Scheme).filter(Scheme.user_id == user.id).order_by(Scheme.id)]


def go(url: str, error: str | None = None):
    if error:
        url += ("&" if "?" in url else "?") + "error=" + quote(error)
    return RedirectResponse(url, status_code=303)


def page(request: Request, name: str, user=None, **ctx):
    return templates.TemplateResponse(request, name, {
        "user": user, "rail": _rail(user) if user else [], "error": request.query_params.get("error"), **ctx})


def pct(vals, p):
    if not vals:
        return None
    vals = sorted(vals)
    return vals[min(len(vals) - 1, int(round(p / 100 * (len(vals) - 1))))]


def _throttle(request: Request):
    ip, now = request.client.host if request.client else "?", time.time()
    q = _attempts[ip]
    while q and q[0] < now - 600:
        q.popleft()
    if len(q) >= 10:
        raise HTTPException(429, "Too many attempts. Try again in a few minutes.")
    q.append(now)


def _login_response(user: User):
    r = RedirectResponse("/", status_code=303)
    r.set_cookie("sentinel_session", make_session(user.id), httponly=True, samesite="lax",
                 secure=config.SECURE_COOKIES, max_age=14 * 86400)
    return r


def log(db, user, action, detail="", scheme_id=None):
    audit.record(db, action, detail, scheme_id=scheme_id, user_id=user.id, actor=user.email)


# ---- auth ------------------------------------------------------------------
@router.get("/login")
def login_form(request: Request):
    return page(request, "login.html", mode="login")


@router.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    _throttle(request)
    u = db.query(User).filter(User.email == email.strip().lower()).first()
    if not u or not verify_password(password, u.password_hash):
        if u:
            audit.record(db, "Failed sign-in", "Wrong password", user_id=u.id, actor=u.email)
        return go("/login", "Email or password is incorrect.")
    log(db, u, "Signed in")
    return _login_response(u)


@router.get("/signup")
def signup_form(request: Request):
    return page(request, "login.html", mode="signup", signup_open=config.ALLOW_SIGNUP)


@router.post("/signup")
def signup(request: Request, email: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    _throttle(request)
    if not config.ALLOW_SIGNUP:
        return go("/signup", "Sign-ups are closed on this server.")
    email = email.strip().lower()
    if "@" not in email or len(password) < 8:
        return go("/signup", "Use a valid email and a password of at least 8 characters.")
    if db.query(User).filter(User.email == email).first():
        return go("/signup", "That email already has an account.")
    u = User(email=email, password_hash=hash_password(password))
    db.add(u)
    db.commit()
    log(db, u, "Account created")
    return _login_response(u)


@router.post("/logout")
def logout():
    r = RedirectResponse("/login", status_code=303)
    r.delete_cookie("sentinel_session")
    return r


# ---- applications ----------------------------------------------------------
@router.get("/")
def index(request: Request, user: User = Depends(get_user), db: Session = Depends(get_db)):
    rows = []
    for s in db.query(Scheme).filter(Scheme.user_id == user.id).order_by(Scheme.id).all():
        mons = db.query(Monitor).filter(Monitor.scheme_id == s.id).all()
        rows.append({"s": s, "label": effective(db, s), "monitors": len(mons), "passing": sum(1 for m in mons if m.last_ok),
                     "open": db.query(Incident).filter(Incident.scheme_id == s.id, Incident.status != "Resolved").count()})
    return page(request, "index.html", user, rows=rows)


@router.get("/activity")
def account_activity(request: Request, user: User = Depends(get_user), db: Session = Depends(get_db)):
    rows = db.query(Activity).filter(Activity.user_id == user.id).order_by(Activity.ts.desc()).limit(200).all()
    names = {s.id: s.name for s in db.query(Scheme).filter(Scheme.user_id == user.id)}
    return page(request, "activity.html", user, rows=rows, names=names)


@router.get("/schemes/new")
def scheme_new(request: Request, user: User = Depends(get_user)):
    return page(request, "scheme_new.html", user)


@router.post("/schemes")
def scheme_create(request: Request, name: str = Form(...), app_type: str = Form("Web"),
                  environment: str = Form("Production"), base_url: str = Form(""),
                  user: User = Depends(get_user), db: Session = Depends(get_db)):
    base_url = base_url.strip().rstrip("/")
    if base_url:
        p = urlsplit(base_url)
        if p.scheme not in ("http", "https") or not p.hostname:
            return go("/schemes/new", "The URL must start with http:// or https://")
    key = generate_key()
    name = name.strip()[:120]
    s = Scheme(user_id=user.id, name=name, app_name=name, app_type="Mobile" if app_type == "Mobile" else "Web",
               environment=environment if environment in ("Development", "Staging", "Production") else "Production",
               base_url=base_url or None, key_hash=hash_key(key), key_hint=key[-4:])
    db.add(s)
    db.commit()
    if s.base_url:  # a public URL needs nothing installed: start watching it straight away
        db.add(Monitor(scheme_id=s.id, name="Home page", target="/", expected_status=200, max_ms=3000, interval_seconds=60))
        db.commit()
    log(db, user, "Application created", f"{s.name} ({s.environment})", s.id)
    return page(request, "connect.html", user, s=s, key=key, regenerated=False, starter=bool(s.base_url), current_sid=s.id, tab="connect")


@router.get("/schemes/{sid}/connect")
def connect_help(sid: int, request: Request, user: User = Depends(get_user), db: Session = Depends(get_db)):
    s = own_scheme(db, user, sid)
    return page(request, "connect.html", user, s=s, key=None, regenerated=False, starter=False, current_sid=sid, tab="connect")


@router.get("/schemes/{sid}/status.json")
def status_json(sid: int, user: User = Depends(get_user), db: Session = Depends(get_db)):
    s = own_scheme(db, user, sid)
    return JSONResponse({"label": effective(db, s), "connection": s.status, "tunnel": s.tunnel_status,
                         "last_signal": s.last_heartbeat.isoformat() + "Z" if s.last_heartbeat else None})


@router.get("/schemes/{sid}")
def scheme_page(sid: int, request: Request, tab: str = "overview", level: str = "", q: str = "",
                user: User = Depends(get_user), db: Session = Depends(get_db)):
    s = own_scheme(db, user, sid)
    monitors = db.query(Monitor).filter(Monitor.scheme_id == sid).order_by(Monitor.id).all()
    total = len(monitors)
    passing = sum(1 for m in monitors if m.last_ok)
    failing = sum(1 for m in monitors if m.last_ok is False)
    never = sum(1 for m in monitors if m.last_ok is None)
    if not total:
        hero = "No checks yet. Add a monitor and Sentinel starts checking within a minute."
    else:
        hero = f"{passing} of {total} checks passing" + (f", {failing} failing" if failing else "") + (f", {never} not run yet" if never else "") + "."
    for m in monitors:
        try:
            m.header_names = ", ".join(json.loads(m.headers).keys()) if m.headers else ""
        except ValueError:
            m.header_names = ""
        m.step_names = []
        if (m.kind or "http") == "flow":
            try:
                m.step_names = [st.name for st in checks.parse_flow(m.steps or "")]
            except ValueError:
                pass
    ctx = {"s": s, "tab": tab, "level": level, "q": q, "label": effective(db, s), "hero": hero, "current_sid": sid,
           "monitors": monitors}
    since = utcnow() - timedelta(hours=24)
    if tab == "overview":
        for m in monitors:
            m.recent = list(reversed(db.query(CheckResult).filter(CheckResult.monitor_id == m.id)
                                     .order_by(CheckResult.ts.desc()).limit(48).all()))
            m.spark = spark([r.duration_ms for r in m.recent])
        rs = db.query(CheckResult.ok, CheckResult.duration_ms).filter(CheckResult.scheme_id == sid, CheckResult.ts >= since).all()
        durs = [d for ok, d in rs if d is not None]
        series = [d for (d,) in reversed(db.query(CheckResult.duration_ms).filter(CheckResult.scheme_id == sid)
                                         .order_by(CheckResult.ts.desc()).limit(120).all())]
        ctx["stats"] = {"total": len(rs), "availability": (100 * sum(1 for ok, _ in rs if ok) / len(rs)) if rs else None,
                        "error_rate": (100 * sum(1 for ok, _ in rs if not ok) / len(rs)) if rs else None,
                        "p50": pct(durs, 50), "p95": pct(durs, 95), "p99": pct(durs, 99)}
        ctx["chart"] = spark(series, 720, 120)
        ctx["chart_max"] = max([d for d in series if d is not None], default=None)
        ctx["open_count"] = db.query(Incident).filter(Incident.scheme_id == sid, Incident.status != "Resolved").count()
        ctx["recent_incidents"] = db.query(Incident).filter(Incident.scheme_id == sid).order_by(Incident.last_seen.desc()).limit(5).all()
    elif tab == "monitors":
        for m in monitors:
            m.last = db.query(CheckResult).filter(CheckResult.monitor_id == m.id).order_by(CheckResult.ts.desc()).first()
    elif tab == "executions":
        names = {m.id: m.name for m in monitors}
        rows = []
        for r in db.query(CheckResult).filter(CheckResult.scheme_id == sid).order_by(CheckResult.ts.desc()).limit(100):
            try:
                d = json.loads(r.detail) if r.detail else None
            except ValueError:
                d = None
            rows.append((r, names.get(r.monitor_id, "deleted monitor"), d))
        ctx["results"] = rows
    elif tab == "logs":
        qry = db.query(LogEntry).filter(LogEntry.scheme_id == sid)
        if level:
            qry = qry.filter(LogEntry.level == level.upper())
        if q:
            qry = qry.filter(LogEntry.message.ilike(f"%{q}%") | (LogEntry.correlation_id == q))
        ctx["logs"] = qry.order_by(LogEntry.ts.desc()).limit(200).all()
    elif tab == "incidents":
        ctx["incidents"] = db.query(Incident).filter(Incident.scheme_id == sid).order_by(Incident.last_seen.desc()).limit(100).all()
    elif tab == "activity":
        ctx["activity"] = db.query(Activity).filter(Activity.scheme_id == sid).order_by(Activity.ts.desc()).limit(200).all()
    elif tab == "integrations":
        ctx["channels"] = db.query(AlertChannel).filter(AlertChannel.scheme_id == sid).all()
    return page(request, "scheme.html", user, **ctx)


@router.post("/schemes/{sid}/regenerate-key")
def regenerate_key(sid: int, request: Request, user: User = Depends(get_user), db: Session = Depends(get_db)):
    s = own_scheme(db, user, sid)
    key = generate_key()
    s.revoked_key_hash, s.key_hash, s.key_hint = s.key_hash, hash_key(key), key[-4:]
    s.status = "Suspended" if s.suspended else "Pending"
    db.commit()
    log(db, user, "Key regenerated", "The previous key no longer works", sid)
    return page(request, "connect.html", user, s=s, key=key, regenerated=True, starter=False, current_sid=sid, tab="connect")


@router.post("/schemes/{sid}/suspend")
async def toggle_suspend(sid: int, request: Request, user: User = Depends(get_user), db: Session = Depends(get_db)):
    s = own_scheme(db, user, sid)
    s.suspended = not s.suspended
    s.status = "Suspended" if s.suspended else ("Disconnected" if s.last_connected else "Pending")
    db.commit()
    log(db, user, "Connection suspended" if s.suspended else "Connection resumed", "", sid)
    if s.suspended:
        await request.app.state.tunnels.disconnect(sid)
    return go(f"/schemes/{sid}?tab=integrations")


@router.post("/schemes/{sid}/tunnel/disconnect")
async def tunnel_disconnect(sid: int, request: Request, user: User = Depends(get_user), db: Session = Depends(get_db)):
    own_scheme(db, user, sid)
    log(db, user, "Tunnel disconnected by owner", "", sid)
    await request.app.state.tunnels.disconnect(sid)
    return go(f"/schemes/{sid}?tab=integrations")


@router.post("/schemes/{sid}/delete")
async def scheme_delete(sid: int, request: Request, user: User = Depends(get_user), db: Session = Depends(get_db)):
    s = own_scheme(db, user, sid)
    name = s.name
    await request.app.state.tunnels.disconnect(sid)
    for model in (Monitor, CheckResult, LogEntry, Incident, AlertChannel):
        db.query(model).filter(model.scheme_id == sid).delete()
    db.delete(s)
    db.commit()
    log(db, user, "Application deleted", name)
    return go("/")


# ---- monitors --------------------------------------------------------------
def _own_monitor(db, user, sid, mid):
    own_scheme(db, user, sid)
    m = db.get(Monitor, mid)
    if not m or m.scheme_id != sid:
        raise HTTPException(404)
    return m


@router.post("/schemes/{sid}/monitors")
def monitor_create(sid: int, name: str = Form(...), target: str = Form(...), method: str = Form("GET"),
                   expected_status: int = Form(200), max_ms: int = Form(1500), expected_field: str = Form(""),
                   expected_content_type: str = Form(""), interval_seconds: int = Form(300),
                   headers: str = Form(""), body: str = Form(""),
                   user: User = Depends(get_user), db: Session = Depends(get_db)):
    own_scheme(db, user, sid)
    back = f"/schemes/{sid}?tab=monitors"
    target = target.strip()
    if not target.startswith("/"):
        try:
            validate_public_url(target)
        except ValueError as e:
            return go(back, str(e))
    headers = headers.strip()
    if headers:
        try:
            h = json.loads(headers)
            if not isinstance(h, dict):
                raise ValueError
        except ValueError:
            return go(back, 'Headers must be a JSON object, for example {"Authorization": "Bearer abc"}')
    m = Monitor(scheme_id=sid, name=name.strip()[:120], target=target[:500],
                method=method if method in ("GET", "HEAD", "POST") else "GET", expected_status=expected_status,
                max_ms=max(0, max_ms), expected_field=expected_field.strip() or None,
                expected_content_type=expected_content_type.strip() or None, headers=headers or None,
                body=body.strip() or None, kind="http", interval_seconds=min(max(interval_seconds, 30), 86400))
    db.add(m)
    db.commit()
    log(db, user, "Monitor created", f"{m.name}: {m.method} {m.target}", sid)
    return go(back)


@router.post("/schemes/{sid}/flows")
def flow_create(sid: int, name: str = Form(...), steps: str = Form(...), interval_seconds: int = Form(300),
                user: User = Depends(get_user), db: Session = Depends(get_db)):
    own_scheme(db, user, sid)
    back = f"/schemes/{sid}?tab=monitors"
    try:
        specs = checks.parse_flow(steps)
        for sp in specs:
            if not sp.target.startswith("/"):
                validate_public_url(sp.target)
    except ValueError as e:
        return go(back, str(e))
    m = Monitor(scheme_id=sid, name=name.strip()[:120], target=f"flow, {len(specs)} steps", method="GET",
                expected_status=200, max_ms=0, kind="flow", steps=steps.strip(),
                interval_seconds=min(max(interval_seconds, 30), 86400))
    db.add(m)
    db.commit()
    log(db, user, "Flow created", f"{m.name}: {len(specs)} steps", sid)
    return go(back)


@router.post("/schemes/{sid}/monitors/{mid}/toggle")
def monitor_toggle(sid: int, mid: int, user: User = Depends(get_user), db: Session = Depends(get_db)):
    m = _own_monitor(db, user, sid, mid)
    m.enabled = not m.enabled
    db.commit()
    log(db, user, "Monitor resumed" if m.enabled else "Monitor paused", m.name, sid)
    return go(f"/schemes/{sid}?tab=monitors")


@router.post("/schemes/{sid}/monitors/{mid}/delete")
def monitor_delete(sid: int, mid: int, user: User = Depends(get_user), db: Session = Depends(get_db)):
    m = _own_monitor(db, user, sid, mid)
    name = m.name
    db.query(CheckResult).filter(CheckResult.monitor_id == mid).delete()
    db.delete(m)
    db.commit()
    log(db, user, "Monitor deleted", name, sid)
    return go(f"/schemes/{sid}?tab=monitors")


@router.post("/schemes/{sid}/run-all")
async def run_all(sid: int, request: Request, user: User = Depends(get_user), db: Session = Depends(get_db)):
    own_scheme(db, user, sid)
    ids = [i for (i,) in db.query(Monitor.id).filter(Monitor.scheme_id == sid, Monitor.enabled.is_(True))]
    log(db, user, "Run all", f"{len(ids)} checks", sid)
    await asyncio.gather(*[scheduler.run_and_record(i, request.app.state.tunnels) for i in ids])
    return go(f"/schemes/{sid}?tab=executions")


@router.post("/schemes/{sid}/monitors/{mid}/run")
async def monitor_run(sid: int, mid: int, request: Request, user: User = Depends(get_user), db: Session = Depends(get_db)):
    m = _own_monitor(db, user, sid, mid)
    log(db, user, "Manual run", m.name, sid)
    await scheduler.run_and_record(mid, request.app.state.tunnels)
    return go(f"/schemes/{sid}?tab=executions")


# ---- incidents, channels, exports ------------------------------------------
@router.post("/schemes/{sid}/incidents/{iid}")
def incident_update(sid: int, iid: int, status: str = Form(...), notes: str = Form(""),
                    user: User = Depends(get_user), db: Session = Depends(get_db)):
    own_scheme(db, user, sid)
    inc = db.get(Incident, iid)
    if not inc or inc.scheme_id != sid or status not in ("Open", "Acknowledged", "Investigating", "Resolved"):
        raise HTTPException(404)
    inc.status = status
    inc.resolved_at = utcnow() if status == "Resolved" else None
    if notes.strip():
        inc.notes = ((inc.notes + "\n") if inc.notes else "") + notes.strip()
    db.commit()
    log(db, user, "Incident updated", f"#{iid} set to {status}", sid)
    return go(f"/schemes/{sid}?tab=incidents")


@router.post("/schemes/{sid}/channels")
def channel_add(sid: int, kind: str = Form(...), target: str = Form(...),
                user: User = Depends(get_user), db: Session = Depends(get_db)):
    own_scheme(db, user, sid)
    back = f"/schemes/{sid}?tab=integrations"
    target = target.strip()
    if kind not in ("email", "slack", "discord", "teams", "webhook"):
        return go(back, "Unknown channel type.")
    if kind == "email":
        if "@" not in target:
            return go(back, "Enter a valid email address.")
    else:
        try:
            validate_public_url(target)
        except ValueError as e:
            return go(back, str(e))
    db.add(AlertChannel(scheme_id=sid, kind=kind, target=target[:500]))
    db.commit()
    log(db, user, "Alert channel added", kind, sid)
    return go(back)


@router.post("/schemes/{sid}/channels/{cid}/delete")
def channel_delete(sid: int, cid: int, user: User = Depends(get_user), db: Session = Depends(get_db)):
    own_scheme(db, user, sid)
    db.query(AlertChannel).filter(AlertChannel.id == cid, AlertChannel.scheme_id == sid).delete()
    db.commit()
    log(db, user, "Alert channel removed", "", sid)
    return go(f"/schemes/{sid}?tab=integrations")


@router.get("/schemes/{sid}/export/{what}.csv")
def export_csv(sid: int, what: str, user: User = Depends(get_user), db: Session = Depends(get_db)):
    own_scheme(db, user, sid)
    buf = io.StringIO()
    w = csv.writer(buf)
    if what == "checks":
        w.writerow(["execution_id", "time_utc", "monitor_id", "ok", "status_code", "duration_ms", "error"])
        for r in db.query(CheckResult).filter(CheckResult.scheme_id == sid).order_by(CheckResult.ts.desc()).limit(10000):
            w.writerow([f"EX-{r.id}", r.ts.isoformat(), r.monitor_id, r.ok, r.status_code, r.duration_ms, r.error])
    elif what == "logs":
        w.writerow(["time_utc", "level", "message", "metadata", "correlation_id"])
        for r in db.query(LogEntry).filter(LogEntry.scheme_id == sid).order_by(LogEntry.ts.desc()).limit(10000):
            w.writerow([r.ts.isoformat(), r.level, r.message, r.meta, r.correlation_id])
    elif what == "incidents":
        w.writerow(["id", "severity", "status", "title", "first_seen", "last_seen", "count", "notes"])
        for r in db.query(Incident).filter(Incident.scheme_id == sid).order_by(Incident.first_seen.desc()):
            w.writerow([r.id, r.severity, r.status, r.title, r.first_seen.isoformat(), r.last_seen.isoformat(), r.count, r.notes])
    elif what == "activity":
        w.writerow(["time_utc", "actor", "action", "detail"])
        for r in db.query(Activity).filter(Activity.scheme_id == sid).order_by(Activity.ts.desc()).limit(10000):
            w.writerow([r.ts.isoformat(), r.actor, r.action, r.detail])
    else:
        raise HTTPException(404)
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="sentinel-{what}-{sid}.csv"'})


@router.get("/download/{name}")
def download(name: str):
    """Public on purpose: these files contain no secrets, and it makes one-line setup possible."""
    path = DOWNLOADS.get(name)
    if not path or not path.exists():
        raise HTTPException(404)
    return FileResponse(path, filename=name, media_type="text/plain")
