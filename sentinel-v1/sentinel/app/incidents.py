from sqlalchemy.orm import Session

from .models import Incident, utcnow


def open_or_update(db: Session, scheme_id: int, fingerprint: str, title: str, severity: str, monitor_id: int | None = None):
    """Group repeated failures into one incident. Returns (incident, is_new)."""
    inc = (db.query(Incident)
           .filter(Incident.scheme_id == scheme_id, Incident.fingerprint == fingerprint, Incident.status != "Resolved")
           .first())
    now = utcnow()
    if inc:
        inc.last_seen = now
        inc.count += 1
        if severity == "Critical":
            inc.severity = "Critical"
        db.commit()
        return inc, False
    inc = Incident(scheme_id=scheme_id, monitor_id=monitor_id, fingerprint=fingerprint,
                   title=title[:300], severity=severity, first_seen=now, last_seen=now)
    db.add(inc)
    db.commit()
    return inc, True


def resolve(db: Session, scheme_id: int, fingerprint: str, note: str = "Auto-resolved: check passed again"):
    inc = (db.query(Incident)
           .filter(Incident.scheme_id == scheme_id, Incident.fingerprint == fingerprint, Incident.status != "Resolved")
           .first())
    if not inc:
        return None
    inc.status = "Resolved"
    inc.resolved_at = utcnow()
    inc.notes = ((inc.notes + "\n") if inc.notes else "") + note
    db.commit()
    return inc
