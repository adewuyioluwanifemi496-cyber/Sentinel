import os


def _db_url() -> str:
    url = os.getenv("DATABASE_URL", "sqlite:///./sentinel.db")
    for old in ("postgres://", "postgresql://"):
        if url.startswith(old):
            return "postgresql+psycopg://" + url[len(old):]
    return url


DATABASE_URL = _db_url()
SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-me")
PUBLIC_URL = (os.getenv("PUBLIC_URL") or os.getenv("RENDER_EXTERNAL_URL") or "http://localhost:8000").rstrip("/")
SECURE_COOKIES = PUBLIC_URL.startswith("https://")

# Monitoring safety: block checks against private/internal addresses unless explicitly allowed (dev only).
ALLOW_PRIVATE_TARGETS = os.getenv("ALLOW_PRIVATE_TARGETS", "false").lower() == "true"
ALLOW_SIGNUP = os.getenv("ALLOW_SIGNUP", "true").lower() == "true"

RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "14"))
HEARTBEAT_TIMEOUT = int(os.getenv("HEARTBEAT_TIMEOUT", "90"))
TICK_SECONDS = int(os.getenv("TICK_SECONDS", "5"))

SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", "sentinel@localhost")
