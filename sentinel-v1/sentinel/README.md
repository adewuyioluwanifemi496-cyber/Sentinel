# Sentinel V1

Application monitoring + testing platform (FastAPI, Postgres, server-rendered dashboard).

## What's in V1
- Accounts, Testing Schemes, 40-character connection keys (shown once, stored hashed, revocable)
- Python SDK (`sdk/python/sentinel.py`): connect, heartbeats, structured logs, error grouping
- Remote Access Agent (`agent/sentinel_agent.py`) + Tunnel Gateway: connect apps that already exist, no code changes
- HTTP/API monitors (status, latency, required JSON field, content type) on a schedule, via tunnel or public URL
- Incidents (grouped, with status workflow), alerts (email, Slack, Discord, Teams, webhook), CSV exports

Not in V1: Appium/mobile, Docker-isolated Playwright workers, ClickHouse, Celery/Redis, billing. See `docs/`.

## Deploy on Render
1. Push this folder to a GitHub repo.
2. Render: New > Blueprint > pick the repo (uses `render.yaml`).
3. After the first deploy, open the service URL, create your account, then set `ALLOW_SIGNUP=false`.
4. Optional email alerts: set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`.

## Run locally
    pip install -r requirements.txt
    uvicorn app.main:app --reload          # http://localhost:8000 (SQLite by default)
    ALLOW_PRIVATE_TARGETS=true ...         # only if you want monitors to hit localhost directly

## Test
    python tests/smoke_test.py             # 30 end-to-end checks against a live local server

## Environment variables
DATABASE_URL, SECRET_KEY, PUBLIC_URL (auto from RENDER_EXTERNAL_URL), ALLOW_SIGNUP, ALLOW_PRIVATE_TARGETS,
RETENTION_DAYS (14), HEARTBEAT_TIMEOUT (90), SMTP_*.
