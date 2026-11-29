"""Executes one monitor check and judges the result against the monitor's expectations."""
import asyncio
import json
import time

import httpx

from .netsafety import validate_public_url
from .tunnel import TunnelError


def _has_field(obj, path: str) -> bool:
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False
    return True


async def _fetch(m, s, tunnels):
    target = m.target
    if target.startswith("/"):
        if s.base_url:
            url = s.base_url.rstrip("/") + target
        elif tunnels.is_active(s.id):
            return await tunnels.forward(s.id, m.method, target, {"accept": "*/*"}, b"")
        else:
            raise ValueError("No base URL set and no tunnel connected for this application")
    else:
        url = target
    await asyncio.to_thread(validate_public_url, url)
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as c:
        r = await c.request(m.method, url, headers={"User-Agent": "Sentinel-Monitor/1.0"})
        return r.status_code, dict(r.headers), r.content[:1_000_000]


async def execute(m, s, tunnels) -> dict:
    start = time.perf_counter()
    try:
        status, headers, body = await _fetch(m, s, tunnels)
    except TunnelError as e:
        return dict(ok=False, status_code=None, duration_ms=None, error=str(e), severity="Critical")
    except (httpx.HTTPError, ValueError) as e:
        return dict(ok=False, status_code=None, duration_ms=None,
                    error=f"Request failed: {e or type(e).__name__}", severity="Critical")
    dur = int((time.perf_counter() - start) * 1000)
    headers = {k.lower(): v for k, v in headers.items()}

    problems, severity = [], "Warning"
    if status != m.expected_status:
        problems.append(f"Expected status {m.expected_status}, got {status}")
        if status >= 500:
            severity = "Critical"
    if m.expected_content_type and m.expected_content_type.lower() not in headers.get("content-type", "").lower():
        problems.append(f"Expected content type {m.expected_content_type}")
    if m.expected_field:
        try:
            if not _has_field(json.loads(body), m.expected_field):
                problems.append(f"Response is missing field '{m.expected_field}'")
        except ValueError:
            problems.append("Response is not valid JSON")
    if m.max_ms and dur > m.max_ms:
        problems.append(f"Slow response: {dur} ms (limit {m.max_ms} ms)")
    return dict(ok=not problems, status_code=status, duration_ms=dur,
                error="; ".join(problems) or None, severity=severity)
