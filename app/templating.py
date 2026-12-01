from datetime import datetime
from pathlib import Path

from fastapi.templating import Jinja2Templates

from . import config
from .models import utcnow

BASE = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE / "templates"))


def fmt(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S") + " UTC" if dt else "never"


def ago(dt: datetime | None) -> str:
    if not dt:
        return "never"
    s = int((utcnow() - dt).total_seconds())
    if s < 60:
        return f"{max(s, 0)}s ago"
    if s < 3600:
        return f"{s // 60}m ago"
    if s < 86400:
        return f"{s // 3600}h ago"
    return f"{s // 86400}d ago"


templates.env.filters["fmt"] = fmt
templates.env.filters["ago"] = ago
templates.env.globals["public_url"] = config.PUBLIC_URL
