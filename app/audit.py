from .models import Activity


def record(db, action: str, detail: str = "", *, scheme_id=None, user_id=None, actor: str = "system"):
    db.add(Activity(action=action[:80], detail=(detail or "")[:500] or None, scheme_id=scheme_id, user_id=user_id, actor=actor[:255]))
    db.commit()
