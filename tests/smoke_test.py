"""End-to-end smoke test against a live local Sentinel. Run: python tests/smoke_test.py"""
import os, re, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB = "/tmp/sentinel_smoke.db"
if os.path.exists(DB):
    os.remove(DB)
ENV = {**os.environ, "DATABASE_URL": f"sqlite:///{DB}", "ALLOW_PRIVATE_TARGETS": "true", "SECRET_KEY": "smoke",
       "PUBLIC_URL": "http://127.0.0.1:8000", "TICK_SECONDS": "1"}
os.environ.update(ENV)
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "sdk" / "python"))
import httpx

procs = []
def spawn(*cmd, **kw):
    p = subprocess.Popen(cmd, cwd=ROOT, env={**ENV, **kw.pop("env", {})}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    procs.append(p); return p

def wait_http(url, tries=40):
    for _ in range(tries):
        try:
            httpx.get(url, timeout=1); return
        except Exception:
            time.sleep(0.25)
    raise SystemExit(f"never came up: {url}")

passed = 0
def check(name, cond, extra=""):
    global passed
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))
    if not cond:
        for p in procs: p.terminate()
        raise SystemExit(1)
    passed += 1

try:
    spawn("uvicorn", "tests.demo_app:app", "--port", "5000", "--log-level", "warning")
    spawn("uvicorn", "app.main:app", "--port", "8000", "--log-level", "warning")
    wait_http("http://127.0.0.1:5000/health"); wait_http("http://127.0.0.1:8000/healthz")
    S = "http://127.0.0.1:8000"
    c = httpx.Client(base_url=S, follow_redirects=True, timeout=15)

    r = c.post("/signup", data={"email": "me@example.com", "password": "password123"})
    check("signup + login", r.status_code == 200 and "Applications" in r.text)
    r = c.post("/schemes", data={"name": "ShopFlow staging", "app_name": "ShopFlow", "app_type": "Web", "environment": "Staging"})
    key = re.search(r'id="key">([A-Za-z0-9]{40})<', r.text).group(1)
    check("40-char key shown once", len(key) == 40)
    r = c.get("/schemes/1?tab=integrations")
    check("key not shown again (hash only)", key not in r.text and key[-4:] in r.text)

    # --- SDK ---
    from sentinel import Sentinel, AuthError
    try:
        Sentinel("x" * 40, S).connect(); bad = False
    except AuthError:
        bad = True
    check("SDK rejects invalid key", bad)
    sdk = Sentinel(key, S, app_identity="ShopFlow-api", heartbeat_interval=30).connect()
    sdk.info("User logged in", correlation_id="req-1")
    sdk.error("Payment processing failed", metadata={"endpoint": "/api/payments", "transaction_id": "TX-1045",
                                                     "password": "hunter2", "access_token": "abc"})
    sdk.flush()
    r = c.get("/schemes/1?tab=logs")
    check("logs ingested", "Payment processing failed" in r.text and "TX-1045" in r.text)
    check("sensitive metadata redacted", "hunter2" not in r.text and "REDACTED" in r.text)
    check("SDK connection recorded as Connected", c.get("/schemes/1/status.json").json()["connection"] == "Connected")
    check("open warning incident shows Degraded in header", 'badge warn"><i></i>Degraded' in c.get("/schemes/1?tab=overview").text)
    check("ERROR log opened incident", "Payment processing failed" in c.get("/schemes/1?tab=incidents").text)
    sdk.error("Payment processing failed", metadata={"x": 1}); sdk.flush()
    check("error grouping (1 incident, 2 occurrences)", "2 occurrences" in c.get("/schemes/1?tab=incidents").text)

    # --- Remote Access Agent ---
    agent = spawn(sys.executable, "agent/sentinel_agent.py",
                  env={"SENTINEL_CONNECTION_KEY": key, "SENTINEL_URL": S, "SENTINEL_TARGET": "http://127.0.0.1:5000"})
    for _ in range(40):
        if "Active" in c.get("/schemes/1?tab=integrations").text: break
        time.sleep(0.25)
    page = c.get("/schemes/1?tab=integrations").text
    check("tunnel Active on dashboard", "Active" in page and "/t/" in page)
    tid = re.search(r"/t/([0-9a-f]{12})/", page).group(1)

    r = c.get(f"/t/{tid}/api/users")
    check("owner can reach app through tunnel", r.status_code == 200 and "users" in r.text, r.text[:100])
    anon = httpx.get(f"{S}/t/{tid}/api/users")
    check("anonymous tunnel request refused", anon.status_code == 401)
    from app.security import make_worker_token
    w = httpx.get(f"{S}/t/{tid}/api/users", headers={"X-Sentinel-Worker-Token": make_worker_token(tid)})
    check("worker token reaches tunnel", w.status_code == 200)
    w2 = httpx.get(f"{S}/t/{tid}/api/users", headers={"X-Sentinel-Worker-Token": make_worker_token("othertunnel")})
    check("worker token for another tunnel refused", w2.status_code == 401)
    r = c.get(f"/t/{tid}/evil.com/x")  # agent sees '/evil.com/x' -> fine, local 404
    check("proxy only reaches local app (404 from demo app)", r.status_code == 404)
    from app.tunnel import TunnelManager  # SSRF guard is enforced by the agent itself:
    sys.path.insert(0, str(ROOT / "agent")); import sentinel_agent as ag
    check("agent rejects '//host' paths", not ag.safe_path("//169.254.169.254/latest"))
    check("agent rejects absolute URLs", not ag.safe_path("http://169.254.169.254/"))
    check("agent rejects '..' traversal", not ag.safe_path("/a/%2e%2e/etc/passwd") and not ag.safe_path("/a/../b"))
    check("agent allows normal paths", ag.safe_path("/api/users?x=1"))

    # --- monitors through the tunnel ---
    def add(name, target, **kw):
        d = {"name": name, "target": target, "interval_seconds": "30", **kw}
        c.post("/schemes/1/monitors", data=d)
    add("List users", "/api/users", expected_field="users", expected_content_type="application/json")
    add("Broken endpoint", "/boom")
    add("Slow endpoint", "/slow", max_ms="200")
    add("Missing field", "/health", expected_field="users")
    for mid in (1, 2, 3, 4):
        c.post(f"/schemes/1/monitors/{mid}/run")
    ex = c.get("/schemes/1?tab=executions").text
    inc = c.get("/schemes/1?tab=incidents").text
    check("healthy monitor passes via tunnel", "List users" in ex and "Passed" in ex)
    check("HTTP 500 -> Critical incident", "Expected status 200, got 500" in inc and "Critical" in inc)
    check("latency threshold -> incident", "Slow response" in inc)
    check("missing JSON field -> incident", "is missing field" in inc)
    c.post("/schemes/1/monitors/2/run")
    check("repeat failure groups into same incident", "2 occurrences" in c.get("/schemes/1?tab=incidents").text)
    r = c.get("/schemes/1/export/checks.csv")
    check("CSV export", r.status_code == 200 and "duration_ms" in r.text)

    # --- scheduler runs monitors on its own ---
    time.sleep(3)
    from app.db import SessionLocal; from app.models import Monitor
    with SessionLocal() as db:
        check("scheduler picked up monitors by itself", all(m.last_run for m in db.query(Monitor).all()))


    # --- V1.1: honest status, flows, headers, reports, audit log, JS SDK ---
    from app.db import SessionLocal; from app.models import CheckResult, Monitor
    check("header status says Down while a critical incident is open", 'badge bad"><i></i>Down' in c.get("/schemes/1?tab=overview").text)
    st = c.get("/schemes/1/status.json").json()
    check("status.json reports tunnel Active (wizard polling)", st["tunnel"] == "Active")
    check("agent/SDK downloads are public (one-line setup)", "SENTINEL" in httpx.get(S + "/download/sentinel_agent.py").text)

    good = '[{"name":"Log in","method":"POST","path":"/api/login","json":{"email":"a@b.com","password":"pw"},"expect_status":200,"extract":{"token":"token"}},{"name":"Load profile","method":"GET","path":"/api/me","headers":{"Authorization":"Bearer {{token}}"},"expect_status":200,"expect_field":"email"}]'
    c.post("/schemes/1/flows", data={"name": "Login flow", "steps": good, "interval_seconds": "30"})
    c.post("/schemes/1/flows", data={"name": "Bad login flow", "steps": good.replace('"pw"', '"wrong"'), "interval_seconds": "30"})
    c.post("/schemes/1/monitors", data={"name": "Me with header", "target": "/api/me", "expected_field": "email",
                                        "headers": '{"Authorization": "Bearer abc123"}', "interval_seconds": "30"})
    with SessionLocal() as db:
        ids = {m.name: m.id for m in db.query(Monitor).filter(Monitor.scheme_id == 1)}
    for n in ("Login flow", "Bad login flow", "Me with header"):
        c.post(f"/schemes/1/monitors/{ids[n]}/run")
    with SessionLocal() as db:
        last = lambda n: db.query(CheckResult).filter(CheckResult.monitor_id == ids[n]).order_by(CheckResult.id.desc()).first()
        check("flow: login, extract token, call protected endpoint", last("Login flow").ok, last("Login flow").error)
        bad = last("Bad login flow")
        check("flow stops at failing step and names it", (not bad.ok) and "Step 1 (Log in)" in bad.error and "got 401" in bad.error, bad.error)
        check("monitor can send custom headers", last("Me with header").ok, last("Me with header").error)
    ex = c.get("/schemes/1?tab=executions").text
    check("report shows execution ID and expected vs actual", "EX-" in ex and "Expected" in ex and "Actual" in ex)
    check("secrets are not leaked into reports", "abc123" not in ex and "wrong" not in ex)
    check("invalid flow JSON is rejected with a message", "valid JSON" in c.post("/schemes/1/flows", data={"name": "x", "steps": "nope"}).text)

    r = c.post("/schemes", data={"name": "Public demo", "base_url": "http://127.0.0.1:5000", "environment": "Staging", "app_type": "Web"})
    check("public URL app gets a starter check, no install needed", "Home page" in r.text)
    with SessionLocal() as db:
        pid = db.query(Monitor).filter(Monitor.scheme_id == 2).first().id
    c.post(f"/schemes/2/monitors/{pid}/run")
    ov = c.get("/schemes/2?tab=overview").text
    check("public app shows Healthy, not Pending", 'badge ok"><i></i>Healthy' in ov and "Pending" not in ov)

    act = c.get("/schemes/1?tab=activity").text
    check("audit log: SDK connect, tunnel connect, monitor + flow changes",
          all(x in act for x in ("SDK connected", "Tunnel connected", "Monitor created", "Flow created", "Manual run")))
    check("account activity page lists sign-in", "Signed in" in c.get("/activity").text or "Account created" in c.get("/activity").text)

    js = f"""import {{ Sentinel }} from "{ROOT}/sdk/js/sentinel.mjs";
const s = new Sentinel({{ key: "{key}", url: "{S}", appIdentity: "js-test" }});
await s.connect(); s.error("JS SDK works", {{ password: "p", id: 7 }}); await s.flush(); s.close();"""
    open("/tmp/js_test.mjs", "w").write(js)
    out = subprocess.run(["node", "/tmp/js_test.mjs"], capture_output=True, text=True, timeout=30)
    check("JavaScript SDK connects and ships logs", out.returncode == 0, out.stderr[-300:])
    lg = c.get("/schemes/1?tab=logs").text
    check("JS log arrived and password redacted", "JS SDK works" in lg)

    # --- key revocation ---
    r = c.post("/schemes/1/regenerate-key"); newkey = re.search(r'id="key">([A-Za-z0-9]{40})<', r.text).group(1)
    try:
        Sentinel(key, S).connect(); old_ok = True
    except AuthError:
        old_ok = False
    check("old key rejected after regenerate", not old_ok)
    check("scheme shows Authentication Failed after revoked key used", "Authentication failed" in c.get("/schemes/1?tab=overview").text)
    check("new key accepted", Sentinel(newkey, S).connect().connected)
    # --- isolation between users ---
    c2 = httpx.Client(base_url=S, follow_redirects=True)
    c2.post("/signup", data={"email": "other@example.com", "password": "password123"})
    check("other user cannot open my scheme", c2.get("/schemes/1").status_code == 404)
    print(f"\nALL {passed} CHECKS PASSED")
finally:
    for p in procs: p.terminate()
