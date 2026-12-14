"""Standalone Real-Time Dark-Luxury SOC Console for Enixera-Sec-Bot.

Features:
  - Clean header (no distracting status pills)
  - 2-second SSE live telemetry sparklines (CPU, RAM, Disk, Open Ports)
  - Postman-style Server / SSH / Password / Env Variable Vault (Fernet encrypted)
  - TCP + SSH handshake test & read-only remote SSH audit
  - Bring-Your-Own-DB (BYODB) health & one-click masked server sync
  - Real-time Log Watcher alert stream & MITRE ATT&CK FTS5 catalog explorer
"""

from __future__ import annotations

import json
import os
import queue
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import __version__
from .core.db_adapter import dispatch_webhook_alert, get_db_adapter
from .core.env_vault import EnvVault
from .core.host_audit import audit_local_host
from .core.log_watcher import RealTimeLogWatcher
from .core.rea_bridge import rea_status, triage_artifact
from .core.rules_db import catalog_stats, search_rules
from .core.scheduler_runner import run_scheduled_scan
from .core.ssh_runner import run_ssh_readonly_audit, test_ssh_environment
from .core.telemetry import RealTimeTelemetryCollector


CONSOLE_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Enixera-Sec-Bot · Real-Time SOC Console</title>
<style>
  :root {
    --bg: #0b0d12;
    --surface: #12161f;
    --surface-2: #181d29;
    --border: #242b3b;
    --text: #eef1f7;
    --muted: #8b95a8;
    --gold: #d4af37;
    --gold-soft: rgba(212, 175, 55, 0.14);
    --green: #34d399;
    --red: #f87171;
    --amber: #fbbf24;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 14px;
    line-height: 1.5;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 16px 24px;
    border-bottom: 1px solid var(--border);
    background: #0e1118;
    position: sticky;
    top: 0;
    z-index: 20;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 36px; height: 36px; border-radius: 10px;
    background: linear-gradient(135deg, #d4af37, #9c7918);
    color: #0b0d12; font-weight: 800; display: grid; place-items: center;
    letter-spacing: 0.04em;
  }
  .brand h1 { margin: 0; font-size: 16px; letter-spacing: 0.04em; }
  .brand small { color: var(--muted); font-size: 12px; }
  .tabs { display: flex; gap: 8px; }
  .tab-btn {
    background: transparent; color: var(--muted); border: 1px solid var(--border);
    padding: 7px 14px; border-radius: 8px; cursor: pointer; font-weight: 500;
  }
  .tab-btn.active {
    color: #0b0d12; background: var(--gold); border-color: var(--gold);
  }
  main { max-width: 1320px; margin: 0 auto; padding: 20px 24px 48px; }
  .panel { display: none; }
  .panel.active { display: block; }
  .grid { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); margin-bottom: 18px; }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 16px;
  }
  .card h3 { margin: 0 0 8px; font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
  .metric { font-size: 26px; font-weight: 700; color: var(--text); }
  .metric.gold { color: var(--gold); }
  .spark { width: 100%; height: 42px; margin-top: 8px; }
  .row { display: grid; grid-template-columns: 320px 1fr; gap: 16px; }
  @media (max-width: 900px) { .row { grid-template-columns: 1fr; } }
  input, select, textarea {
    width: 100%; background: var(--surface-2); color: var(--text);
    border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px;
    font-family: inherit; font-size: 13px;
  }
  label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }
  .form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 12px; }
  .btn {
    background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 14px; cursor: pointer; font-weight: 500;
  }
  .btn.primary { background: var(--gold); color: #0b0d12; border-color: var(--gold); }
  .btn:hover { opacity: 0.92; }
  .env-item {
    padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border);
    margin-bottom: 8px; cursor: pointer; background: var(--surface-2);
  }
  .env-item.active { border-color: var(--gold); background: var(--gold-soft); }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; }
  th { color: var(--muted); font-size: 11px; text-transform: uppercase; }
  pre {
    background: #080a0f; border: 1px solid var(--border); border-radius: 10px;
    padding: 12px; overflow: auto; max-height: 360px; font-size: 12px;
    font-family: "JetBrains Mono", Consolas, monospace;
  }
  .sev-critical { color: var(--red); font-weight: 700; }
  .sev-high { color: var(--amber); font-weight: 700; }
  .sev-medium { color: var(--gold); }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo">EX</div>
    <div>
      <h1>ENIXERA-SEC-BOT SOC CONSOLE</h1>
      <small>Standalone AI Server Security · MITRE ATT&amp;CK · Postman Env Vault · Bring-Your-Own-DB</small>
    </div>
  </div>
  <nav class="tabs">
    <button class="tab-btn active" onclick="showTab('overview', this)">Overview</button>
    <button class="tab-btn" onclick="showTab('vault', this)">Server &amp; SSH Vault</button>
    <button class="tab-btn" onclick="showTab('rules', this)">MITRE Rules</button>
    <button class="tab-btn" onclick="showTab('byodb', this)">BYODB Storage</button>
  </nav>
</header>

<main>
  <!-- OVERVIEW -->
  <section id="tab-overview" class="panel active">
    <div class="grid">
      <div class="card">
        <h3>CPU Utilization</h3>
        <div class="metric gold" id="m-cpu">--%</div>
        <svg class="spark" id="sp-cpu" viewBox="0 0 200 40"></svg>
      </div>
      <div class="card">
        <h3>Memory Usage</h3>
        <div class="metric" id="m-mem">--%</div>
        <svg class="spark" id="sp-mem" viewBox="0 0 200 40"></svg>
      </div>
      <div class="card">
        <h3>Disk Usage</h3>
        <div class="metric" id="m-disk">--%</div>
        <div style="color:var(--muted);font-size:12px" id="m-host">Sampling host...</div>
      </div>
      <div class="card">
        <h3>Listening Ports</h3>
        <div class="metric" id="m-ports">--</div>
        <div style="color:var(--muted);font-size:12px" id="m-rules">Rules catalog loading...</div>
      </div>
    </div>

    <div class="card" style="margin-bottom:16px">
      <h3>Quick Defensive Actions (100% Read-Only)</h3>
      <div class="actions">
        <button class="btn primary" id="btn-run-audit" onclick="runAudit(this)">Run Local Read-Only Audit</button>
        <button class="btn" id="btn-run-sched" onclick="runScheduled(this)">Run Scheduled Delta Scan + Save DB</button>
        <button class="btn" onclick="refreshDb()">Refresh BYODB Status</button>
      </div>
      <pre id="audit-out" style="margin-top:12px">Click "Run Local Read-Only Audit" to inspect host posture and MITRE risk score.</pre>
    </div>

    <div class="card" style="margin-bottom:16px">
      <h3>Persisted Scheduled Scan History (BYODB Auto-Load)</h3>
      <table>
        <thead><tr><th>Scan ID</th><th>Timestamp (UTC)</th><th>Profile</th><th>Risk / Grade</th><th>Delta</th><th>Findings</th></tr></thead>
        <tbody id="sched-history-body"><tr><td colspan="6" style="color:var(--muted)">Loading persisted scans...</td></tr></tbody>
      </table>
    </div>

    <div class="card">
      <h3>Real-Time Log Watcher Alerts</h3>
      <table>
        <thead><tr><th>Time (UTC)</th><th>Severity</th><th>Rule</th><th>MITRE</th><th>Evidence</th></tr></thead>
        <tbody id="alerts-body"><tr><td colspan="5" style="color:var(--muted)">No live alerts yet.</td></tr></tbody>
      </table>
    </div>
  </section>

  <!-- POSTMAN ENV VAULT -->
  <section id="tab-vault" class="panel">
    <div class="row">
      <div class="card">
        <h3>Saved Server Environments</h3>
        <div id="env-list"></div>
        <button class="btn primary" style="width:100%;margin-top:8px" onclick="newEnv()">+ New Server Environment</button>
      </div>
      <div class="card">
        <h3>Postman-Style Server, SSH, Password &amp; Env Editor</h3>
        <input type="hidden" id="ev-id" />
        <div class="form-grid">
          <div><label>Environment Name</label><input id="ev-name" placeholder="Prod-API-01" /></div>
          <div><label>Host / IP</label><input id="ev-host" placeholder="10.0.0.25" /></div>
          <div><label>SSH Port</label><input id="ev-port" type="number" value="22" /></div>
          <div><label>SSH Username</label><input id="ev-user" placeholder="ubuntu" /></div>
          <div><label>Auth Type</label>
            <select id="ev-auth"><option value="key">SSH Key</option><option value="password">Password</option><option value="agent">SSH Agent</option></select>
          </div>
          <div><label>Server Profile</label>
            <select id="ev-profile">
              <option value="linux-server">linux-server</option>
              <option value="windows-server">windows-server</option>
              <option value="container-k8s">container-k8s</option>
              <option value="web-api">web-api</option>
            </select>
          </div>
          <div><label>SSH Password (Fernet Encrypted)</label><input id="ev-pass" type="password" placeholder="Leave blank to keep existing" /></div>
          <div><label>Private Key Path</label><input id="ev-key" placeholder="~/.ssh/id_ed25519" /></div>
        </div>
        <label>Environment Variables (one per line: KEY=VALUE or secret:KEY=VALUE)</label>
        <textarea id="ev-vars" rows="5" placeholder="LOG_DIR=/var/log/nginx&#10;secret:DB_PASS=changeme"></textarea>
        <div class="actions">
          <button class="btn primary" onclick="saveEnv()">Save Encrypted Env</button>
          <button class="btn" onclick="testSsh()">Test TCP + SSH</button>
          <button class="btn" onclick="auditSsh()">Run Remote SSH Audit</button>
          <button class="btn" onclick="exportPostman()">Export Postman JSON</button>
        </div>
        <pre id="vault-out" style="margin-top:12px">Vault ready (Fernet AES-128 encrypted at rest).</pre>
      </div>
    </div>
  </section>

  <!-- MITRE RULES -->
  <section id="tab-rules" class="panel">
    <div class="card">
      <h3>MITRE ATT&amp;CK FTS5 Rules Explorer</h3>
      <div style="display:flex;gap:8px;margin-bottom:12px">
        <input id="q-rules" placeholder="Search rules (e.g. ssh brute force, webshell, T1059)..." />
        <button class="btn primary" onclick="searchRules()">Search</button>
      </div>
      <table>
        <thead><tr><th>ID</th><th>Severity</th><th>Source</th><th>Tactic</th><th>Title</th></tr></thead>
        <tbody id="rules-body"></tbody>
      </table>
    </div>
  </section>

  <!-- BYODB -->
  <section id="tab-byodb" class="panel">
    <div class="card">
      <h3>Bring-Your-Own-DB (BYODB) Backend Status</h3>
      <p style="color:var(--muted)">Configure <code>ENIXERA_DB_BACKEND</code> in <code>.env</code> as <code>sqlite</code> (default), <code>postgres</code>, or <code>http-nosql</code>. Plaintext SSH passwords are NEVER synced to external databases.</p>
      <div class="actions">
        <button class="btn primary" onclick="refreshDb()">Check DB Health</button>
        <button class="btn" onclick="syncServers()">Sync Masked Server Metadata</button>
      </div>
      <pre id="db-out" style="margin-top:12px">Checking backend...</pre>
    </div>
  </section>
</main>

<script>
const cpuHist = [], memHist = [];
function showTab(id, btn) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  if (btn) btn.classList.add('active');
  if (id === 'vault') loadEnvs();
  if (id === 'byodb') refreshDb();
}
function drawSpark(svgId, arr) {
  const svg = document.getElementById(svgId);
  if (!svg || arr.length < 2) return;
  const pts = arr.map((v, i) => `${(i/(arr.length-1))*200},${40 - Math.min(100, Math.max(0, v))*0.38}`).join(' ');
  svg.innerHTML = `<polyline fill="none" stroke="#d4af37" stroke-width="2" points="${pts}" />`;
}
async function api(url, opts) {
  const r = await fetch(url, opts);
  return await r.json();
}
async function initStatus() {
  const s = await api('/api/status');
  const total = s.catalog && s.catalog.total_rules ? s.catalog.total_rules : 0;
  document.getElementById('m-rules').textContent = total ? `${total.toLocaleString()} MITRE rules indexed` : 'Run rules ingest to index catalog';
  refreshDb();
  refreshScanHistory();
}
async function refreshScanHistory() {
  try {
    const r = await api('/api/schedule/history');
    const tb = document.getElementById('sched-history-body');
    const rows = r.scan_history || [];
    if (!rows.length) {
      tb.innerHTML = '<tr><td colspan="6" style="color:var(--muted)">No scheduled scans saved yet.</td></tr>';
      return;
    }
    tb.innerHTML = rows.map(row => `<tr><td><code>${row.scan_id||''}</code></td><td>${row.timestamp_utc||''}</td><td>${row.server_profile||''}</td><td>${row.risk_score??0}/100 (${row.grade||'A'})</td><td>${row.risk_delta >= 0 ? '+' + (row.risk_delta||0) : row.risk_delta}</td><td>${row.findings_count??0}</td></tr>`).join('');
  } catch (e) {}
}
function connectSse() {
  const es = new EventSource('/api/stream');
  es.addEventListener('telemetry', e => {
    const d = JSON.parse(e.data);
    document.getElementById('m-cpu').textContent = (d.cpu_pct ?? 0).toFixed(1) + '%';
    document.getElementById('m-mem').textContent = (d.ram_pct ?? 0).toFixed(1) + '%';
    document.getElementById('m-disk').textContent = (d.disk_pct ?? 0).toFixed(1) + '%';
    document.getElementById('m-ports').textContent = d.tcp_listening ?? 0;
    document.getElementById('m-host').textContent = `${d.hostname || 'host'} · ${d.process_count || 0} procs`;
    cpuHist.push(d.cpu_pct ?? 0); if (cpuHist.length > 30) cpuHist.shift();
    memHist.push(d.ram_pct ?? 0); if (memHist.length > 30) memHist.shift();
    drawSpark('sp-cpu', cpuHist); drawSpark('sp-mem', memHist);
  });
  es.addEventListener('alert', e => {
    const a = JSON.parse(e.data);
    const tb = document.getElementById('alerts-body');
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${a.timestamp_utc||''}</td><td class="sev-${(a.severity||'').toLowerCase()}">${a.severity||''}</td><td>${a.title||''}</td><td>${(a.technique_ids||[]).join(', ')}</td><td>${a.evidence||''}</td>`;
    tb.prepend(tr);
  });
}
async function runWithTimer(btn, label, fn) {
  const orig = btn ? btn.textContent : '';
  const t0 = performance.now();
  if (btn) btn.disabled = true;
  const iv = setInterval(() => {
    const sec = ((performance.now() - t0) / 1000).toFixed(1);
    if (btn) btn.textContent = `Running (${sec}s)...`;
    document.getElementById('audit-out').textContent = `[RUNNING ${sec}s] ${label}`;
  }, 100);
  try {
    return await fn(t0);
  } finally {
    clearInterval(iv);
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}
async function runAudit(btn) {
  const t0 = performance.now();
  const r = await runWithTimer(btn, 'Running local read-only audit & CVE checks...', () => api('/api/audit', {method:'POST'}));
  const elapsed = ((performance.now() - t0) / 1000).toFixed(2);
  document.getElementById('audit-out').textContent = `[Completed in ${elapsed}s]\n` + JSON.stringify(r, null, 2);
}
async function runScheduled(btn) {
  const t0 = performance.now();
  const r = await runWithTimer(btn, 'Running scheduled delta scan & saving to BYODB...', () => api('/api/schedule/run', {method:'POST'}));
  const elapsed = ((performance.now() - t0) / 1000).toFixed(2);
  document.getElementById('audit-out').textContent = `[Completed in ${elapsed}s]\n` + JSON.stringify(r, null, 2);
  refreshScanHistory();
}
async function refreshDb() {
  const r = await api('/api/db/status');
  document.getElementById('db-out').textContent = JSON.stringify(r, null, 2);
}
async function syncServers() {
  const r = await api('/api/db/sync-servers', {method:'POST'});
  document.getElementById('db-out').textContent = JSON.stringify(r, null, 2);
}
async function loadEnvs() {
  const r = await api('/api/envs');
  const box = document.getElementById('env-list');
  box.innerHTML = '';
  (r.environments || []).forEach(ev => {
    const srv = ev.server || {};
    const div = document.createElement('div');
    div.className = 'env-item' + (ev.active ? ' active' : '');
    div.innerHTML = `<strong>${ev.name}</strong><div style="font-size:12px;color:var(--muted)">${srv.ssh_user||''}@${srv.host||''}:${srv.ssh_port||22} · ${srv.server_profile||'linux-server'}</div>`;
    div.onclick = () => selectEnv(ev);
    box.appendChild(div);
  });
}
function selectEnv(ev) {
  const srv = ev.server || {};
  document.getElementById('ev-id').value = ev.id || '';
  document.getElementById('ev-name').value = ev.name || '';
  document.getElementById('ev-host').value = srv.host || '';
  document.getElementById('ev-port').value = srv.ssh_port || 22;
  document.getElementById('ev-user').value = srv.ssh_user || '';
  document.getElementById('ev-auth').value = srv.auth_type || 'key';
  document.getElementById('ev-profile').value = srv.server_profile || 'linux-server';
  document.getElementById('ev-key').value = srv.ssh_key_path || '';
  document.getElementById('ev-pass').value = '';
  const lines = (ev.variables || []).map(v => `${v.type === 'secret' ? 'secret:' : ''}${v.key}=${v.value}`);
  document.getElementById('ev-vars').value = lines.join('\n');
}
function newEnv() {
  selectEnv({id:'', name:'', server:{host:'', ssh_port:22, ssh_user:'ubuntu', auth_type:'key', server_profile:'linux-server'}, variables:[]});
}
async function saveEnv() {
  const vars = document.getElementById('ev-vars').value.split(/\r?\n/).filter(Boolean).map(line => {
    let type = 'default';
    if (line.startsWith('secret:')) { type = 'secret'; line = line.slice(7); }
    const idx = line.indexOf('=');
    return idx > 0 ? {key: line.slice(0, idx).trim(), value: line.slice(idx+1).trim(), type, enabled: true} : null;
  }).filter(Boolean);
  const payload = {
    id: document.getElementById('ev-id').value || undefined,
    name: document.getElementById('ev-name').value,
    server: {
      host: document.getElementById('ev-host').value,
      ssh_port: Number(document.getElementById('ev-port').value || 22),
      ssh_user: document.getElementById('ev-user').value,
      auth_type: document.getElementById('ev-auth').value,
      server_profile: document.getElementById('ev-profile').value,
      ssh_key_path: document.getElementById('ev-key').value,
      ssh_password: document.getElementById('ev-pass').value || undefined
    },
    variables: vars
  };
  const r = await api('/api/envs', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
  document.getElementById('vault-out').textContent = JSON.stringify(r, null, 2);
  loadEnvs();
}
async function testSsh() {
  const id = document.getElementById('ev-id').value;
  if (!id) return;
  const r = await api(`/api/envs/${encodeURIComponent(id)}/test`, {method:'POST'});
  document.getElementById('vault-out').textContent = JSON.stringify(r, null, 2);
}
async function auditSsh() {
  const id = document.getElementById('ev-id').value;
  if (!id) return;
  const r = await api(`/api/envs/${encodeURIComponent(id)}/audit`, {method:'POST'});
  document.getElementById('vault-out').textContent = JSON.stringify(r, null, 2);
}
async function exportPostman() {
  const id = document.getElementById('ev-id').value;
  if (!id) return;
  const r = await api(`/api/envs/${encodeURIComponent(id)}/export-postman`);
  document.getElementById('vault-out').textContent = JSON.stringify(r, null, 2);
}
async function searchRules() {
  const q = document.getElementById('q-rules').value;
  const r = await api(`/api/rules?q=${encodeURIComponent(q)}&limit=25`);
  const tb = document.getElementById('rules-body');
  tb.innerHTML = '';
  (r.rules || []).forEach(rule => {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${rule.id}</td><td class="sev-${(rule.severity||'').toLowerCase()}">${rule.severity}</td><td>${rule.source}</td><td>${rule.tactic||''}</td><td>${rule.title}</td>`;
    tb.appendChild(tr);
  });
}
initStatus();
connectSse();
</script>
</body>
</html>
"""


class ConsoleRuntime:
    """Shared state for the HTTP SOC console server."""

    def __init__(
        self,
        watch_logs: list[str] | None = None,
        db_path: str | None = None,
        vault_dir: str | None = None,
    ) -> None:
        self.db_path = db_path
        self.vault = EnvVault(vault_dir)
        self.telemetry = RealTimeTelemetryCollector(interval=2.0)
        self.watcher = RealTimeLogWatcher(paths=watch_logs or [], persist_db=True)
        self._subscribers: list[queue.Queue[tuple[str, dict[str, Any]]]] = []
        self._sub_lock = threading.Lock()

        self.telemetry.add_callback(lambda sample: self.publish("telemetry", sample))
        self.watcher.add_callback(lambda alert: self.publish("alert", alert))

    def start(self) -> None:
        self.telemetry.start()
        if self.watcher.paths:
            self.watcher.start()

    def stop(self) -> None:
        self.telemetry.stop()
        self.watcher.stop()

    def subscribe(self) -> queue.Queue[tuple[str, dict[str, Any]]]:
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=64)
        with self._sub_lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._sub_lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def publish(self, event: str, data: dict[str, Any]) -> None:
        with self._sub_lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait((event, data))
            except queue.Full:
                pass


def build_handler(runtime: ConsoleRuntime) -> type[BaseHTTPRequestHandler]:
    class SocHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path in ("/", "/index.html"):
                body = CONSOLE_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/api/status":
                try:
                    cat = catalog_stats(db_path=runtime.db_path)
                except Exception as exc:
                    cat = {"ok": False, "error": str(exc)}
                self._send_json(
                    {
                        "ok": True,
                        "service": "enixera-sec-bot",
                        "version": __version__,
                        "catalog": cat,
                        "rea": rea_status(fast=True),
                        "watcher": runtime.watcher.status(),
                        "db": get_db_adapter().health(),
                    }
                )
                return

            if path == "/api/schedule/history":
                try:
                    rows = get_db_adapter().list_scans(limit=25)
                    self._send_json({"ok": True, "scan_history": rows})
                except Exception as exc:
                    self._send_json({"ok": False, "error": str(exc), "scan_history": []})
                return

            if path == "/api/db/status":
                self._send_json(get_db_adapter().health())
                return

            if path == "/api/envs":
                self._send_json({"ok": True, **runtime.vault.list_environments()})
                return

            if path.startswith("/api/envs/") and path.endswith("/export-postman"):
                env_id = path.split("/")[3]
                try:
                    self._send_json(runtime.vault.export_postman_environment(env_id, redact_secrets=True))
                except KeyError:
                    self._send_json({"ok": False, "error": "Environment not found"}, HTTPStatus.NOT_FOUND)
                return

            if path == "/api/rules":
                q = (qs.get("q") or [""])[0] or None
                limit = int((qs.get("limit") or ["25"])[0])
                try:
                    self._send_json(search_rules(query=q, limit=limit, db_path=runtime.db_path))
                except Exception as exc:
                    self._send_json({"ok": False, "error": str(exc), "rules": []})
                return

            if path == "/api/stream":
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q = runtime.subscribe()
                try:
                    latest = runtime.telemetry.latest() or runtime.telemetry.sample_once()
                    self.wfile.write(f"event: telemetry\ndata: {json.dumps(latest)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    while True:
                        try:
                            ev, data = q.get(timeout=15.0)
                            self.wfile.write(f"event: {ev}\ndata: {json.dumps(data)}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    runtime.unsubscribe(q)
                return

            self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/audit":
                res = audit_local_host()
                self._send_json(res)
                return

            if path == "/api/schedule/run":
                res = run_scheduled_scan(db_path=runtime.db_path, persist_db=True)
                self._send_json(res)
                return

            if path == "/api/db/sync-servers":
                adapter = get_db_adapter()
                synced = []
                for e in runtime.vault.list_environments().get("environments", []):
                    srv = e.get("server") or {}
                    meta = {
                        "env_id": e["id"],
                        "name": e["name"],
                        "active": e.get("active", False),
                        "host": srv.get("host", ""),
                        "ssh_port": srv.get("ssh_port", 22),
                        "ssh_user": srv.get("ssh_user", "root"),
                        "auth_type": srv.get("auth_type", "key"),
                        "server_profile": srv.get("server_profile", "linux-server"),
                        "os_type": srv.get("os_type", "linux"),
                    }
                    synced.append({"env_id": e["id"], "ok": bool(adapter.save_server(meta).get("ok"))})
                self._send_json({"ok": True, "backend": adapter.backend_name, "synced": synced})
                return

            if path == "/api/envs":
                payload = self._read_json()
                saved = runtime.vault.upsert_environment(payload)
                self._send_json({"ok": True, "environment": saved}, HTTPStatus.CREATED)
                return

            if path.startswith("/api/envs/") and path.endswith("/test"):
                env_id = path.split("/")[3]
                self._send_json(test_ssh_environment(env_id, vault_dir=runtime.vault.vault_dir))
                return

            if path.startswith("/api/envs/") and path.endswith("/audit"):
                env_id = path.split("/")[3]
                self._send_json(run_ssh_readonly_audit(env_id, vault_dir=runtime.vault.vault_dir, db_path=runtime.db_path))
                return

            if path == "/api/rea/triage":
                payload = self._read_json()
                target = payload.get("target_path", "")
                if not target:
                    self._send_json({"ok": False, "error": "target_path required"}, HTTPStatus.BAD_REQUEST)
                    return
                self._send_json(triage_artifact(target, mode=payload.get("mode", "auto"), db_path=runtime.db_path))
                return

            if path == "/api/webhook/test":
                self._send_json(dispatch_webhook_alert("secbot.console_test", {"source": "web_console"}))
                return

            self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)

    return SocHandler


class StandaloneConsoleServer(ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"


def create_server(
    host: str = "127.0.0.1",
    port: int = 4788,
    watch_logs: list[str] | None = None,
    db_path: str | None = None,
    vault_dir: str | None = None,
) -> tuple[ThreadingHTTPServer, ConsoleRuntime]:
    runtime = ConsoleRuntime(watch_logs=watch_logs, db_path=db_path, vault_dir=vault_dir)
    server = StandaloneConsoleServer((host, port), build_handler(runtime))
    return server, runtime


def run_console(
    host: str = "127.0.0.1",
    port: int = 4788,
    watch_logs: list[str] | None = None,
    db_path: str | None = None,
) -> None:
    server, runtime = create_server(host=host, port=port, watch_logs=watch_logs, db_path=db_path)
    runtime.start()
    print(f"Enixera-Sec-Bot SOC Console listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        runtime.stop()
        server.server_close()
