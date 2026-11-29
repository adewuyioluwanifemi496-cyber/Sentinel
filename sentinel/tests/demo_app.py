"""Tiny stand-in for a customer's existing app (runs on 127.0.0.1:5000)."""
import asyncio
from fastapi import FastAPI
from fastapi.responses import JSONResponse

app = FastAPI()


@app.get("/api/users")
def users():
    return {"users": [{"id": 1}]}


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/boom")
def boom():
    return JSONResponse({"error": "db down"}, status_code=500)


@app.get("/slow")
async def slow():
    await asyncio.sleep(0.6)
    return {"users": []}
