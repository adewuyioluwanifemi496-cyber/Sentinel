"""Runs a monitor (single request or multi-step flow) and judges it against its expectations."""
import asyncio
import json
import re
import time
from types import SimpleNamespace

import httpx

from .netsafety import validate_public_url
from .security import redact, redact_str
from .tunnel import TunnelError

FLOW_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")


def get_field(obj, path: str):
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False, None
    return True, cur


def _sub(text, vars_):
    if not isinstance(text, str):
        return text
    return re.sub(r"\{\{\s*(\w+)\s*\}\}", lambda m: str(vars_.get(m.group(1), "")), text)


def _snippet(body: bytes) -> str:
    try:
        return json.dumps(redact(json.loads(body)))[:1500]
    except ValueError:
        return redact_str(body[:4000].decode("utf-8", "replace"))[:1500]


def _expected(spec) -> str:
    parts = [f"status {spec.expected_status}"]
    if spec.max_ms:
        parts.append(f"under {spec.max_ms} ms")
    if spec.expected_field:
        parts.append(f"JSON field {spec.expected_field}")
    if spec.expected_content_type:
        parts.append(f"content type {spec.expected_content_type}")
    return ", ".join(parts)


def parse_flow(text: str) -> list:
    try:
        raw = json.loads(text)
    except (ValueError, TypeError):
        raise ValueError("Steps must be valid JSON")
    if not isinstance(raw, list) or not 1 <= len(raw) <= 10:
        raise ValueError("Steps must be a list of 1 to 10 steps")
    specs = []
    for i, st in enumerate(raw, 1):
        try:
            if not isinstance(st, dict):
                raise ValueError(f"Step {i} must be an object")
            target = st.get("path") or st.get("url")
            if not isinstance(target, str) or not target:
                raise ValueError(f"Step {i} needs a path or url")
            method = str(st.get("method", "GET")).upper()
            if method not in FLOW_METHODS:
                raise ValueError(f"Step {i}: method {method} is not supported")
            headers = st.get("headers") or {}
            extract = st.get("extract") or {}
            if not isinstance(headers, dict) or not isinstance(extract, dict):
                raise ValueError(f"Step {i}: headers and extract must be objects")
            body = st.get("body")
            if "json" in st:
                body = json.dumps(st["json"])
                headers = {"content-type": "application/json", **headers}
            specs.append(SimpleNamespace(
                name=str(st.get("name") or f"Step {i}")[:80], method=method, target=target,
                headers={str(k): str(v) for k, v in headers.items()},
                body=None if body is None else str(body),
                expected_status=int(st.get("expect_status", 200)),
                expected_content_type=st.get("expect_content_type"), expected_field=st.get("expect_field"),
                max_ms=int(st.get("max_ms", 3000)), extract={str(k): str(v) for k, v in extract.items()}))
        except (TypeError, ValueError) as e:
            raise ValueError(str(e) if str(e).startswith("Step") else f"Step {i} has an invalid value")
    return specs


def _spec_from_monitor(m):
    headers = json.loads(m.headers) if m.headers else {}
    body = m.body or None
    if body and not any(k.lower() == "content-type" for k in headers):
        headers["content-type"] = "application/json" if body.lstrip()[:1] in "{[" else "text/plain"
    return SimpleNamespace(name=m.name, method=m.method, target=m.target, headers=headers, body=body,
                           expected_status=m.expected_status, expected_content_type=m.expected_content_type,
                           expected_field=m.expected_field, max_ms=m.max_ms, extract={})


async def _send(s, tunnels, method, target, headers, body: bytes):
    if target.startswith("/"):
        if s.base_url:
            url = s.base_url.rstrip("/") + target
        elif tunnels.is_active(s.id):
            return await tunnels.forward(s.id, method, target, headers, body)
        else:
            raise ValueError("No base URL set and no tunnel connected for this application")
    else:
        url = target
    await asyncio.to_thread(validate_public_url, url)
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as c:
        r = await c.request(method, url, headers={"User-Agent": "Sentinel-Monitor/1.0", **headers}, content=body or None)
        return r.status_code, dict(r.headers), r.content[:1_000_000]


async def _run_step(spec, s, tunnels, vars_):
    start = time.perf_counter()
    target = _sub(spec.target, vars_)
    headers = {"accept": "*/*", **{k: _sub(str(v), vars_) for k, v in spec.headers.items()}}
    body = (_sub(spec.body, vars_) or "").encode() if spec.body else b""
    out = {"name": spec.name, "method": spec.method, "target": target, "expected": _expected(spec),
           "request_headers": sorted(spec.headers.keys()), "status": None, "ms": None,
           "content_type": None, "body": None, "ok": False, "error": None, "severity": "Warning"}
    try:
        status, rh, rb = await _send(s, tunnels, spec.method, target, headers, body)
    except TunnelError as e:
        out.update(error=str(e), severity="Critical")
        return out
    except (httpx.HTTPError, ValueError) as e:
        out.update(error=f"Request failed: {e or type(e).__name__}", severity="Critical")
        return out
    dur = int((time.perf_counter() - start) * 1000)
    rh = {k.lower(): v for k, v in rh.items()}
    problems = []
    if status != spec.expected_status:
        problems.append(f"Expected status {spec.expected_status}, got {status}")
        if status >= 500:
            out["severity"] = "Critical"
    if spec.expected_content_type and spec.expected_content_type.lower() not in rh.get("content-type", "").lower():
        problems.append(f"Expected content type {spec.expected_content_type}")
    parsed, is_json = None, False
    if spec.expected_field or spec.extract:
        try:
            parsed, is_json = json.loads(rb), True
        except ValueError:
            problems.append("Response is not valid JSON")
    if is_json and spec.expected_field and not get_field(parsed, spec.expected_field)[0]:
        problems.append(f"Response is missing field '{spec.expected_field}'")
    if is_json and status == spec.expected_status:
        for var, path in spec.extract.items():
            found, val = get_field(parsed, path)
            if found:
                vars_[var] = val
            else:
                problems.append(f"Could not read '{path}' from the response to use as {{{{{var}}}}}")
    if spec.max_ms and dur > spec.max_ms:
        problems.append(f"Slow response: {dur} ms (limit {spec.max_ms} ms)")
    out.update(status=status, ms=dur, content_type=rh.get("content-type"), body=_snippet(rb),
               ok=not problems, error="; ".join(problems) or None)
    return out


async def execute(m, s, tunnels) -> dict:
    if (m.kind or "http") == "flow":
        try:
            specs = parse_flow(m.steps or "")
        except ValueError as e:
            return dict(ok=False, status_code=None, duration_ms=None, error=f"Flow is invalid: {e}", severity="Warning", detail=None)
    else:
        specs = [_spec_from_monitor(m)]
    vars_, steps, total = {}, [], 0
    for i, spec in enumerate(specs, 1):
        step = await _run_step(spec, s, tunnels, vars_)
        steps.append(step)
        total += step["ms"] or 0
        if not step["ok"]:
            prefix = f"Step {i} ({step['name']}): " if len(specs) > 1 else ""
            return dict(ok=False, status_code=step["status"], duration_ms=total or None, error=prefix + (step["error"] or "failed"),
                        severity=step["severity"], detail={"steps": steps})
    return dict(ok=True, status_code=steps[-1]["status"], duration_ms=total, error=None, severity="Warning", detail={"steps": steps})
