// Sentinel JavaScript SDK (Node 18+, Deno, Bun). Use it on a SERVER, never in browser code:
// the connection key must stay secret.
//
//   import { Sentinel } from "./sentinel.mjs";
//   const sentinel = new Sentinel({ key: "<40-char key>", url: "https://your-sentinel.onrender.com" });
//   await sentinel.connect();
//   sentinel.log("ERROR", "Payment processing failed", { transaction_id: "TX-1045" });
//   await sentinel.flush();   // call before a short-lived function exits

export class Sentinel {
  constructor({ key, url, appIdentity = "js-app", heartbeatSeconds = 30 } = {}) {
    if (!key || key.length !== 40) throw new Error("Sentinel: connection key must be 40 characters");
    if (!url) throw new Error("Sentinel: url is required");
    this.key = key; this.url = url.replace(/\/+$/, ""); this.appIdentity = appIdentity;
    this.heartbeatSeconds = heartbeatSeconds; this.queue = []; this.timers = []; this.connected = false;
  }

  async _post(path, body) {
    const r = await fetch(this.url + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${this.key}` },
      body: JSON.stringify(body),
    });
    if (r.status === 401 || r.status === 403) throw new Error("Sentinel: connection key was rejected");
    if (!r.ok) throw new Error(`Sentinel: HTTP ${r.status}`);
    return r.json();
  }

  async connect() {
    await this._post("/api/v1/connect", { app_identity: this.appIdentity, sdk_version: "js-1.0.0",
                                          heartbeat_interval: this.heartbeatSeconds });
    this.connected = true;
    if (!this.timers.length) {
      const hb = setInterval(() => this._post("/api/v1/heartbeat", {}).catch(() => {}), this.heartbeatSeconds * 1000);
      const fl = setInterval(() => this.flush().catch(() => {}), 2000);
      for (const t of [hb, fl]) { if (t.unref) t.unref(); this.timers.push(t); }
    }
    return this;
  }

  log(level, message, metadata = null, correlationId = null) {
    if (this.queue.length >= 5000) this.queue.shift();
    this.queue.push({ level: String(level).toUpperCase(), message: String(message).slice(0, 4000),
                      metadata, correlation_id: correlationId });
  }
  info(m, md) { this.log("INFO", m, md); }
  warning(m, md) { this.log("WARNING", m, md); }
  error(m, md) { this.log("ERROR", m, md); }
  critical(m, md) { this.log("CRITICAL", m, md); }

  async flush() {
    while (this.queue.length) {
      const batch = this.queue.splice(0, 100);
      try { await this._post("/api/v1/logs", { logs: batch }); }
      catch (e) { this.queue.unshift(...batch); throw e; }
    }
  }

  close() { this.timers.forEach(clearInterval); this.timers = []; }
}
