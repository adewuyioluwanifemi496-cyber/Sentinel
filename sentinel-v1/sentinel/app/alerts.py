import logging
import smtplib
from email.message import EmailMessage

import httpx

from . import config
from .models import AlertChannel
from .netsafety import validate_public_url

log = logging.getLogger("sentinel.alerts")


def collect(db, scheme):
    return [(c.kind, c.target) for c in db.query(AlertChannel).filter(AlertChannel.scheme_id == scheme.id)]


def payload(scheme, inc, event: str) -> dict:
    return {
        "event": f"incident.{event}",
        "application": scheme.name,
        "environment": scheme.environment,
        "incident_id": inc.id,
        "title": inc.title,
        "severity": inc.severity,
        "status": inc.status,
        "first_detected": inc.first_seen.isoformat() + "Z",
        "dashboard": f"{config.PUBLIC_URL}/schemes/{scheme.id}?tab=incidents",
    }


def _text(p: dict) -> str:
    return f"[{p['severity']}] {p['application']} ({p['environment']}): {p['title']} - {p['event'].split('.')[1]}\n{p['dashboard']}"


def _email(to: str, p: dict):
    if not config.SMTP_HOST:
        log.warning("SMTP not configured; skipping email to %s", to)
        return
    msg = EmailMessage()
    msg["Subject"] = f"[Sentinel {p['severity']}] {p['application']}: {p['title'][:80]}"
    msg["From"], msg["To"] = config.SMTP_FROM, to
    msg.set_content(_text(p))
    with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as s:
        s.starttls()
        if config.SMTP_USER:
            s.login(config.SMTP_USER, config.SMTP_PASSWORD)
        s.send_message(msg)


def dispatch(channels, p: dict) -> None:
    """Send one alert to every channel. Failures are logged, never raised."""
    for kind, target in channels:
        try:
            if kind == "email":
                _email(target, p)
                continue
            validate_public_url(target)
            body = {"slack": {"text": _text(p)}, "teams": {"text": _text(p)},
                    "discord": {"content": _text(p)}}.get(kind, p)
            httpx.post(target, json=body, timeout=5)
        except Exception as e:  # noqa: BLE001
            log.warning("alert to %s failed: %s", kind, e)
