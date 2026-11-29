"""Sentinel Python SDK: logs, errors and heartbeats from inside your application.

    from sentinel import Sentinel
    sentinel = Sentinel.from_env()   # SENTINEL_CONNECTION_KEY + SENTINEL_URL
    sentinel.connect()
    sentinel.log(level="ERROR", message="Payment processing failed",
                 metadata={"endpoint": "/api/payments", "transaction_id": "TX-1045"})
"""
from __future__ import annotations

import atexit
import collections
import logging
import os
import threading

import httpx

__version__ = "1.0.0"


class SentinelError(Exception):
    pass


class AuthError(SentinelError):
    pass


class Sentinel:
    def __init__(self, key: str, url: str, app_identity: str | None = None, heartbeat_interval: int = 30):
        if len(key) != 40:
            raise SentinelError("Connection key must be 40 characters")
        self.key, self.url = key, url.rstrip("/")
        self.app_identity = app_identity or os.getenv("SENTINEL_APP_IDENTITY") or os.path.basename(os.getcwd())
        self.heartbeat_interval = heartbeat_interval
        self.connected = False
        self._http = httpx.Client(base_url=self.url, timeout=10, headers={
            "Authorization": f"Bearer {key}", "User-Agent": f"sentinel-sdk/{__version__}"})
        self._queue: collections.deque = collections.deque(maxlen=5000)
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    @classmethod
    def from_env(cls, **kw):
        key, url = os.getenv("SENTINEL_CONNECTION_KEY"), os.getenv("SENTINEL_URL")
        if not key or not url:
            raise SentinelError("Set SENTINEL_CONNECTION_KEY and SENTINEL_URL")
        return cls(key.strip(), url.strip(), **kw)

    def _post(self, path: str, payload: dict):
        r = self._http.post(path, json=payload)
        if r.status_code in (401, 403):
            raise AuthError(r.json().get("detail", "Authentication failed"))
        r.raise_for_status()
        return r.json()

    def connect(self):
        """Authenticate (raises AuthError on a bad key), then start heartbeat + log shipping threads."""
        self._post("/api/v1/connect", {"app_identity": self.app_identity, "sdk_version": __version__,
                                       "heartbeat_interval": self.heartbeat_interval})
        self.connected = True
        if not self._threads:
            for fn in (self._heartbeat_loop, self._flush_loop):
                t = threading.Thread(target=fn, daemon=True, name=f"sentinel-{fn.__name__}")
                t.start()
                self._threads.append(t)
            atexit.register(self.close)
        return self

    def _heartbeat_loop(self):
        while not self._stop.wait(self.heartbeat_interval):
            try:
                self._post("/api/v1/heartbeat", {})
                self.connected = True
            except AuthError:
                self.connected = False
                return  # key revoked or suspended: stop quietly, never crash the host app
            except Exception:  # network blip: try again next interval
                self.connected = False

    def _flush_loop(self):
        while not self._stop.wait(2):
            self.flush()

    def log(self, level: str = "INFO", message: str = "", metadata: dict | None = None, correlation_id: str | None = None):
        self._queue.append({"level": str(level).upper(), "message": str(message)[:4000],
                            "metadata": metadata, "correlation_id": correlation_id})

    def debug(self, message, **kw): self.log("DEBUG", message, **kw)
    def info(self, message, **kw): self.log("INFO", message, **kw)
    def warning(self, message, **kw): self.log("WARNING", message, **kw)
    def error(self, message, **kw): self.log("ERROR", message, **kw)
    def critical(self, message, **kw): self.log("CRITICAL", message, **kw)

    def flush(self):
        batch = []
        while self._queue and len(batch) < 100:
            batch.append(self._queue.popleft())
        if not batch:
            return
        try:
            self._post("/api/v1/logs", {"logs": batch})
        except AuthError:
            pass  # dropped: the key is no longer valid
        except Exception:
            self._queue.extendleft(reversed(batch))  # retry on the next flush

    def close(self):
        self._stop.set()
        self.flush()
        self._http.close()

    def logging_handler(self, level=logging.INFO) -> logging.Handler:
        """Attach to Python's logging: logging.getLogger().addHandler(sentinel.logging_handler())"""
        sdk = self

        class _Handler(logging.Handler):
            def emit(self, record):
                sdk.log(record.levelname, self.format(record), {"logger": record.name})

        h = _Handler(level)
        return h
