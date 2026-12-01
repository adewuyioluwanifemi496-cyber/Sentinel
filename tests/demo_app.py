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


from fastapi import Header, Request
from fastapi.responses import HTMLResponse


@app.get("/", response_class=HTMLResponse)
def home():
    return "<h1>Demo shop</h1>"


@app.post("/api/login")
async def login(request: Request):
    data = await request.json()
    if data.get("email") == "a@b.com" and data.get("password") == "pw":
        return {"token": "abc123"}
    return JSONResponse({"error": "bad credentials"}, status_code=401)


@app.get("/api/me")
def me(authorization: str | None = Header(None)):
    if authorization == "Bearer abc123":
        return {"email": "a@b.com"}
    return JSONResponse({"error": "unauthorised"}, status_code=401)
