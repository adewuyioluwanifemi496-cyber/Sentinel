import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from . import routes_api, routes_tunnel, routes_ui, scheduler
from .db import Base, engine, ensure_columns
from .tunnel import TunnelManager


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(engine)
    ensure_columns()  # adds new columns to databases created by an older version
    app.state.tunnels = TunnelManager()
    task = asyncio.create_task(scheduler.loop(app.state.tunnels))
    yield
    task.cancel()


app = FastAPI(title="Sentinel", lifespan=lifespan, docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
app.include_router(routes_api.router)
app.include_router(routes_tunnel.router)
app.include_router(routes_ui.router)


@app.get("/healthz")
def healthz():
    return {"ok": True}
