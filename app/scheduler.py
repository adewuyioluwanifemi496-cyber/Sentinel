"""Background loop: runs due monitors, detects missed heartbeats, prunes old data."""
import asyncio
import json
import logging
from datetime import timedelta

from . import alerts, checks, config, incidents
from .db import SessionLocal
from .models import CheckResult, Incident, LogEntry, Monitor, Scheme, utcnow

log = logging.getLogger("sentinel.scheduler")


def _record(monitor_id: int, r: dict):
    with SessionLocal() as db:
        m = db.get(Monitor, monitor_id)
        if not m:
            return
        s = db.get(Scheme, m.scheme_id)
        now = utcnow()
        db.add(CheckResult(monitor_id=m.id, scheme_id=s.id, ts=now, ok=r["ok"], status_code=r["status_code"],
                           duration_ms=r["duration_ms"], error=r["error"],
                           detail=json.dumps(r.get("detail")) if r.get("detail") else None))
        m.last_run, m.last_ok = now, r["ok"]
        m.consecutive_failures = 0 if r["ok"] else m.consecutive_failures + 1
        db.commit()

        fp = f"mon:{m.id}"
        chans = alerts.collect(db, s)
        if r["ok"]:
            inc = incidents.resolve(db, s.id, fp)
            if inc:
                alerts.dispatch(chans, alerts.payload(s, inc, "resolved"))
        else:
            inc, new = incidents.open_or_update(db, s.id, fp, f"{m.name}: {r['error']}", r["severity"], m.id)
            if new:  # repeated failures only bump the counter -> no notification storm
                alerts.dispatch(chans, alerts.payload(s, inc, "opened"))


def _load(monitor_id: int):
    with SessionLocal() as db:
        m = db.get(Monitor, monitor_id)
        return (m, db.get(Scheme, m.scheme_id)) if m else (None, None)


async def run_and_record(monitor_id: int, tunnels):
    m, s = await asyncio.to_thread(_load, monitor_id)
    if not m or s.suspended:
        return
    try:
        result = await checks.execute(m, s, tunnels)
    except Exception as e:  # noqa: BLE001  (a bug in one check must not kill the scheduler)
        result = dict(ok=False, status_code=None, duration_ms=None, error=f"Internal error: {type(e).__name__}", severity="Warning", detail=None)
    await asyncio.to_thread(_record, monitor_id, result)


def _find_due() -> list[int]:
    now = utcnow()
    with SessionLocal() as db:
        rows = db.query(Monitor.id, Monitor.last_run, Monitor.interval_seconds).filter(Monitor.enabled.is_(True)).all()
    return [i for i, last, every in rows if last is None or (now - last).total_seconds() >= every]


def _check_heartbeats():
    now = utcnow()
    with SessionLocal() as db:
        for s in db.query(Scheme).filter(Scheme.status == "Connected", Scheme.suspended.is_(False)).all():
            limit = max(config.HEARTBEAT_TIMEOUT, 3 * (s.heartbeat_interval or 30))
            if s.last_heartbeat and (now - s.last_heartbeat).total_seconds() > limit:
                s.status = "Disconnected"
                db.commit()
                inc, new = incidents.open_or_update(db, s.id, f"hb:{s.id}", "Application stopped sending heartbeats", "Warning")
                if new:
                    alerts.dispatch(alerts.collect(db, s), alerts.payload(s, inc, "opened"))


def _prune():
    cutoff = utcnow() - timedelta(days=config.RETENTION_DAYS)
    with SessionLocal() as db:
        db.query(CheckResult).filter(CheckResult.ts < cutoff).delete()
        db.query(LogEntry).filter(LogEntry.ts < cutoff).delete()
        db.query(Incident).filter(Incident.status == "Resolved", Incident.resolved_at < cutoff).delete()
        db.commit()


async def loop(tunnels):
    running: set[int] = set()
    sem = asyncio.Semaphore(10)
    ticks = 0

    async def one(mid: int):
        async with sem:
            try:
                await run_and_record(mid, tunnels)
            finally:
                running.discard(mid)

    while True:
        try:
            for mid in await asyncio.to_thread(_find_due):
                if mid not in running:
                    running.add(mid)
                    asyncio.create_task(one(mid))
            await asyncio.to_thread(_check_heartbeats)
            if ticks % max(1, 3600 // config.TICK_SECONDS) == 0:
                await asyncio.to_thread(_prune)
        except Exception:  # noqa: BLE001
            log.exception("scheduler tick failed")
        ticks += 1
        await asyncio.sleep(config.TICK_SECONDS)
