import secrets
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def utcnow() -> datetime:
    """Naive UTC timestamps everywhere (works the same on SQLite and Postgres)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Scheme(Base):
    """A Testing Scheme: one application in one environment, with its own connection key."""
    __tablename__ = "schemes"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    app_name: Mapped[str] = mapped_column(String(120))
    app_type: Mapped[str] = mapped_column(String(20), default="Web")
    environment: Mapped[str] = mapped_column(String(20), default="Production")
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    base_url: Mapped[str | None] = mapped_column(String(500), nullable=True)

    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    revoked_key_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    key_hint: Mapped[str] = mapped_column(String(8), default="")
    suspended: Mapped[bool] = mapped_column(Boolean, default=False)

    status: Mapped[str] = mapped_column(String(30), default="Pending")
    last_connected: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_heartbeat: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    app_identity: Mapped[str | None] = mapped_column(String(200), nullable=True)
    sdk_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    heartbeat_interval: Mapped[int] = mapped_column(Integer, default=30)

    tunnel_id: Mapped[str] = mapped_column(String(24), unique=True, default=lambda: secrets.token_hex(6))
    tunnel_status: Mapped[str] = mapped_column(String(20), default="Not Connected")
    tunnel_target: Mapped[str | None] = mapped_column(String(300), nullable=True)
    tunnel_agent_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    tunnel_created: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    tunnel_last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Monitor(Base):
    __tablename__ = "monitors"
    id: Mapped[int] = mapped_column(primary_key=True)
    scheme_id: Mapped[int] = mapped_column(ForeignKey("schemes.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    target: Mapped[str] = mapped_column(String(500))  # full URL, or a path like /api/users
    method: Mapped[str] = mapped_column(String(10), default="GET")
    expected_status: Mapped[int] = mapped_column(Integer, default=200)
    max_ms: Mapped[int] = mapped_column(Integer, default=1500)
    expected_field: Mapped[str | None] = mapped_column(String(120), nullable=True)
    expected_content_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    interval_seconds: Mapped[int] = mapped_column(Integer, default=300)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    headers: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON object of request headers
    body: Mapped[str | None] = mapped_column(Text, nullable=True)
    kind: Mapped[str | None] = mapped_column(String(10), nullable=True, default="http")  # http | flow
    steps: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON list, for flows


class CheckResult(Base):
    __tablename__ = "check_results"
    id: Mapped[int] = mapped_column(primary_key=True)
    monitor_id: Mapped[int] = mapped_column(Integer)
    scheme_id: Mapped[int] = mapped_column(Integer)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    ok: Mapped[bool] = mapped_column(Boolean)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON: per-step expected vs actual
    __table_args__ = (Index("ix_check_monitor_ts", "monitor_id", "ts"), Index("ix_check_scheme_ts", "scheme_id", "ts"))


class LogEntry(Base):
    __tablename__ = "log_entries"
    id: Mapped[int] = mapped_column(primary_key=True)
    scheme_id: Mapped[int] = mapped_column(Integer)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    level: Mapped[str] = mapped_column(String(10))
    message: Mapped[str] = mapped_column(Text)
    meta: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON, already redacted
    correlation_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    __table_args__ = (Index("ix_log_scheme_ts", "scheme_id", "ts"),)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(primary_key=True)
    scheme_id: Mapped[int] = mapped_column(Integer, index=True)
    monitor_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(80))
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(10), default="Warning")
    status: Mapped[str] = mapped_column(String(20), default="Open")
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    count: Mapped[int] = mapped_column(Integer, default=1)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    __table_args__ = (Index("ix_incident_fp", "scheme_id", "fingerprint", "status"),)


class AlertChannel(Base):
    __tablename__ = "alert_channels"
    id: Mapped[int] = mapped_column(primary_key=True)
    scheme_id: Mapped[int] = mapped_column(Integer, index=True)
    kind: Mapped[str] = mapped_column(String(20))  # email | slack | discord | teams | webhook
    target: Mapped[str] = mapped_column(String(500))


class Activity(Base):
    """Audit log: who did what, and what the SDK/agent did."""
    __tablename__ = "activity"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    scheme_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    actor: Mapped[str] = mapped_column(String(255), default="system")
    action: Mapped[str] = mapped_column(String(80))
    detail: Mapped[str | None] = mapped_column(String(500), nullable=True)
