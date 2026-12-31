/* Enixera-Sec-Bot Official Documentation Corpus (12 Chapters · 100% Standalone · Zero PII) */
(function () {
  "use strict";

  function esc(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function codeBlock(title, code) {
    return (
      `<div class="code-block">` +
      `<div class="code-header"><span>${esc(title)}</span><button type="button" class="copy-btn">Copy</button></div>` +
      `<pre><code>${esc(code.trim())}</code></pre>` +
      `</div>`
    );
  }

  function tabGroup(tabs) {
    const bar = tabs
      .map((t, i) => `<button type="button" class="tab-trigger ${i === 0 ? "active" : ""}">${esc(t.label)}</button>`)
      .join("");
    const panes = tabs
      .map((t, i) => `<div class="tab-pane ${i === 0 ? "active" : ""}">${codeBlock(t.file || t.label, t.code)}</div>`)
      .join("");
    return `<div class="tab-group"><div class="tab-bar">${bar}</div>${panes}</div>`;
  }

  function callout(kind, title, bodyHtml) {
    return `<div class="callout ${kind}"><div class="callout-title">${esc(title)}</div>${bodyHtml}</div>`;
  }

  const ARCH_SVG = `
<div class="diagram-box">
<svg viewBox="0 0 760 250" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Enixera-Sec-Bot Standalone Architecture">
  <defs>
    <marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/>
    </marker>
  </defs>
  <rect x="12" y="18" width="180" height="214" rx="10" fill="none" stroke="#38bdf8" stroke-width="1.5" stroke-dasharray="4 3"/>
  <text x="102" y="42" text-anchor="middle" fill="#38bdf8" font-size="11" font-weight="700">INTERFACES</text>
  <rect x="28" y="56" width="148" height="40" rx="7" fill="#162033" stroke="#2b3a55"/>
  <text x="102" y="80" text-anchor="middle" fill="#e6edf6" font-size="12" font-weight="600">CLI (enixera-sec-bot)</text>
  <rect x="28" y="110" width="148" height="40" rx="7" fill="#162033" stroke="#2b3a55"/>
  <text x="102" y="134" text-anchor="middle" fill="#e6edf6" font-size="12" font-weight="600">MCP Server (10 Tools)</text>
  <rect x="28" y="164" width="148" height="44" rx="7" fill="#162033" stroke="#e5a93c"/>
  <text x="102" y="184" text-anchor="middle" fill="#e5a93c" font-size="12" font-weight="700">SOC Console (:4788)</text>
  <text x="102" y="199" text-anchor="middle" fill="#93a1b7" font-size="10">SSE Live + Postman Vault</text>

  <line x1="192" y1="125" x2="238" y2="125" stroke="#38bdf8" stroke-width="2" marker-end="url(#arr)"/>

  <rect x="242" y="18" width="256" height="214" rx="10" fill="none" stroke="#e5a93c" stroke-width="1.5"/>
  <text x="370" y="42" text-anchor="middle" fill="#e5a93c" font-size="11" font-weight="700">DEFENSIVE SECURITY CORE</text>
  <rect x="258" y="56" width="224" height="34" rx="6" fill="#162033" stroke="#2b3a55"/>
  <text x="370" y="77" text-anchor="middle" fill="#e6edf6" font-size="11.5">12,000+ MITRE ATT&amp;CK SQLite FTS5</text>
  <rect x="258" y="98" width="224" height="34" rx="6" fill="#162033" stroke="#2b3a55"/>
  <text x="370" y="119" text-anchor="middle" fill="#e6edf6" font-size="11.5">Read-Only Host Audit + Log Hunter</text>
  <rect x="258" y="140" width="224" height="34" rx="6" fill="#162033" stroke="#2b3a55"/>
  <text x="370" y="161" text-anchor="middle" fill="#e6edf6" font-size="11.5">Fernet AES-128 SSH &amp; Env Vault</text>
  <rect x="258" y="182" width="224" height="34" rx="6" fill="#162033" stroke="#2b3a55"/>
  <text x="370" y="203" text-anchor="middle" fill="#e6edf6" font-size="11.5">REA Static Artifact Triage</text>

  <line x1="498" y1="125" x2="544" y2="125" stroke="#38bdf8" stroke-width="2" marker-end="url(#arr)"/>

  <rect x="548" y="18" width="198" height="214" rx="10" fill="none" stroke="#34d399" stroke-width="1.5"/>
  <text x="647" y="42" text-anchor="middle" fill="#34d399" font-size="11" font-weight="700">BRING YOUR OWN DB</text>
  <rect x="564" y="56" width="166" height="34" rx="6" fill="#132622" stroke="#34d399"/>
  <text x="647" y="77" text-anchor="middle" fill="#34d399" font-size="11.5" font-weight="600">SQLite WAL (Default)</text>
  <rect x="564" y="98" width="166" height="34" rx="6" fill="#162033" stroke="#2b3a55"/>
  <text x="647" y="119" text-anchor="middle" fill="#e6edf6" font-size="11.5">PostgreSQL / Supabase</text>
  <rect x="564" y="140" width="166" height="34" rx="6" fill="#162033" stroke="#2b3a55"/>
  <text x="647" y="161" text-anchor="middle" fill="#e6edf6" font-size="11.5">HTTP / NoSQL REST API</text>
  <rect x="564" y="182" width="166" height="34" rx="6" fill="#162033" stroke="#2b3a55"/>
  <text x="647" y="203" text-anchor="middle" fill="#e6edf6" font-size="11.5">Slack / Discord Webhook</text>
</svg>
</div>`;

  const BYODB_SVG = `
<div class="diagram-box">
<svg viewBox="0 0 760 200" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="BYODB Security Boundary">
  <rect x="16" y="24" width="215" height="152" rx="10" fill="#161c29" stroke="#e5a93c" stroke-width="1.6"/>
  <text x="123" y="50" text-anchor="middle" fill="#e5a93c" font-size="12" font-weight="700">LOCAL FERNET VAULT</text>
  <text x="123" y="74" text-anchor="middle" fill="#e6edf6" font-size="11">.enixera_vault/environments.json</text>
  <text x="123" y="98" text-anchor="middle" fill="#93a1b7" font-size="10.5">SSH passwords &amp; secret vars</text>
  <text x="123" y="116" text-anchor="middle" fill="#93a1b7" font-size="10.5">encrypted with AES-128 + HMAC</text>
  <rect x="42" y="132" width="162" height="28" rx="6" fill="rgba(248,113,113,0.16)" stroke="#f87171"/>
  <text x="123" y="150" text-anchor="middle" fill="#f87171" font-size="10.5" font-weight="700">NEVER SYNCED EXTERNALLY</text>

  <rect x="275" y="42" width="190" height="116" rx="10" fill="#162033" stroke="#38bdf8" stroke-width="1.6"/>
  <text x="370" y="70" text-anchor="middle" fill="#38bdf8" font-size="12" font-weight="700">db_adapter.py</text>
  <text x="370" y="94" text-anchor="middle" fill="#e6edf6" font-size="11">Strips passwords/secrets</text>
  <text x="370" y="114" text-anchor="middle" fill="#93a1b7" font-size="10.5">Saves masked server metadata,</text>
  <text x="370" y="132" text-anchor="middle" fill="#93a1b7" font-size="10.5">risk scores, and MITRE alerts</text>

  <rect x="510" y="24" width="234" height="152" rx="10" fill="#132622" stroke="#34d399" stroke-width="1.6"/>
  <text x="627" y="50" text-anchor="middle" fill="#34d399" font-size="12" font-weight="700">YOUR DATABASE</text>
  <text x="627" y="78" text-anchor="middle" fill="#e6edf6" font-size="11">secbot_servers (masked)</text>
  <text x="627" y="102" text-anchor="middle" fill="#e6edf6" font-size="11">secbot_scans (risk + delta)</text>
  <text x="627" y="126" text-anchor="middle" fill="#e6edf6" font-size="11">secbot_alerts (MITRE IDs)</text>
  <text x="627" y="154" text-anchor="middle" fill="#34d399" font-size="10.5">SQLite · Postgres · HTTP · Webhook</text>

  <line x1="231" y1="100" x2="273" y2="100" stroke="#e5a93c" stroke-width="1.8" stroke-dasharray="4 3"/>
  <line x1="465" y1="100" x2="508" y2="100" stroke="#34d399" stroke-width="2"/>
</svg>
</div>`;

  window.ENIXERA_DOCS = {
    version: "0.5.16",
    sections: [
      {
        key: "getting-started",
        title: "Getting Started",
        items: [
          {
            route: "/learn/0.3/overview",
            title: "Overview",
            summary: "architecture & 2026 multi-CVE coverage (NemesIIS, NGINX2Root, Redis, PostgreSQL, Kubernetes).",
            html: `
              <h1>Enixera-Sec-Bot Documentation</h1>
              <p class="lead">A 100% standalone, open-source AI server security CLI, MCP server, and Real-Time SOC Console with Bring-Your-Own-DB (BYODB) storage.</p>

              ${callout(
                "security",
                "Zero Lock-In · Strictly Read-Only",
                "<p>Enixera-Sec-Bot runs completely standalone with zero proprietary cloud dependencies. Audits and SSH collectors never mutate your server configs, firewall rules, or users — all hardening steps are generated as reviewable dry-run playbooks.</p>"
              )}

              <div class="feature-grid">
                <div class="feature-card">
                  <h4>12,000+ MITRE ATT&amp;CK Rules</h4>
                  <p>Index open-source Sigma, Elastic, Splunk, Anvilogic, Sublime, and Panther detection catalogs into sub-millisecond SQLite FTS5.</p>
                </div>
                <div class="feature-card">
                  <h4>Postman-Style SSH Env Vault</h4>
                  <p>Manage servers, SSH ports, keys, passwords, and <code>{{VARIABLE}}</code> environments encrypted at rest with Fernet AES-128.</p>
                </div>
                <div class="feature-card">
                  <h4>Bring Your Own DB (BYODB)</h4>
                  <p>Works out of the box with local SQLite WAL, or plug directly into PostgreSQL, Supabase, HTTP/NoSQL APIs, or Webhooks.</p>
                </div>
                <div class="feature-card">
                  <h4>CLI + MCP + Live SOC Console</h4>
                  <p>Drive investigations from your terminal, connect AI agents over Stdio MCP (10 tools), or monitor 2s live sparklines in the browser.</p>
                </div>
              </div>

              <h2>Architecture Overview</h2>
              <p>Every capability in Enixera-Sec-Bot flows through a clean three-tier standalone architecture:</p>
              ${ARCH_SVG}

              <h2>Console Video Walkthrough (48s · EN / TH)</h2>
              <div class="video-demo-card">
                <div class="video-demo-header">
                  <span><strong>Interactive Walkthrough</strong> · Real-Time SOC Console v0.4.0 (7 Menus)</span>
                  <span>English Voice-Over + Burned-In Subtitles · <a href="./assets/secguard_console_walkthrough_th_v2.mp4" target="_blank" rel="noopener">Watch Thai Version (TH)</a></span>
                </div>
                <video class="video-demo-player" controls preload="metadata" playsinline>
                  <source src="./assets/secguard_console_walkthrough_en_v2.mp4" type="video/mp4" />
                </video>
                <div class="video-demo-meta">
                  <span>00:00 Dashboard &amp; 12k Rules</span>
                  <span>00:06 Postman Vault</span>
                  <span>00:12 FTS5 Explorer</span>
                  <span>00:18 SSE Log Watcher</span>
                  <span>00:22 Host Audit &amp; NemesIIS</span>
                  <span>00:29 REA Triage</span>
                  <span>00:41 Scheduled Scans</span>
                </div>
              </div>
              <p>See full menu details, live execution timers, and API endpoints in <a href="#/learn/0.3/tutorial/realtime-soc">5. Real-Time SOC Console</a>.</p>

              <h2>Who Is This For?</h2>
              <ul>
                <li><strong>DevSecOps &amp; SRE Teams</strong> who want lightweight, read-only server security posture checks without heavy kernel agents.</li>
                <li><strong>AI Agent Builders</strong> using the Model Context Protocol (MCP) or structured <code>--json</code> CLI outputs to automate defensive triage.</li>
                <li><strong>Self-Hosted Infrastructure Operators</strong> who want to connect their own PostgreSQL, Supabase, or SQLite database instead of shipping telemetry to a third-party SaaS.</li>
              </ul>
            `,
          },
          {
            route: "/learn/0.3/installation",
            title: "Installation",
            summary: "Install Enixera-Sec-Bot on Linux, macOS, Windows, or Docker with optional SSH and PostgreSQL drivers.",
            html: `
              <h1>Installation</h1>
              <p class="lead">Enixera-Sec-Bot requires Python 3.10+ and installs cleanly into a virtual environment with optional extras for SSH and PostgreSQL.</p>

              <h2>Install Package</h2>
              <p>Choose your platform below to clone and install the standalone package:</p>
              ${tabGroup([
                {
                  label: "Linux / macOS",
                  file: "bash",
                  code: `git clone https://github.com/nattsukun/Enixera-Sec-Bot.git
cd Enixera-Sec-Bot

python3 -m venv .venv
source .venv/bin/activate

# Core + SSH (Paramiko) + PostgreSQL (psycopg)
pip install -e ".[ssh,postgres]"

# Verify CLI & version
enixera-sec-bot --version`,
                },
                {
                  label: "Windows (PowerShell)",
                  file: "powershell",
                  code: `git clone https://github.com/nattsukun/Enixera-Sec-Bot.git
cd Enixera-Sec-Bot

python -m venv .venv
.\\.venv\\Scripts\\Activate.ps1

# Core + SSH + PostgreSQL extras
python -m pip install -e ".[ssh,postgres]"

# Verify CLI
enixera-sec-bot --version`,
                },
                {
                  label: "Minimal (SQLite Only)",
                  file: "bash",
                  code: `# Lightweight install with zero external database drivers
pip install -e .

# Run immediately using local SQLite WAL
enixera-sec-bot --json db status`,
                },
                {
                  label: "Docker",
                  file: "bash",
                  code: `docker build -t enixera-sec-bot:latest .
docker run --rm -p 127.0.0.1:4788:4788 \\
  -v $(pwd)/data:/app/data \\
  -v $(pwd)/.enixera_vault:/app/.enixera_vault \\
  enixera-sec-bot:latest`,
                },
              ])}

              <h2>Optional: Reverse Engineer Anything (REA)</h2>
              <p>For static binary, JavaScript/Electron, and .NET assembly triage, install the optional open-source <code>rea-agents</code> CLI:</p>
              ${codeBlock(
                "Install REA CLI (Node.js 20+)",
                `npm install -g rea-agents
enixera-sec-bot --json rea status`
              )}

              <h2>Environment Configuration</h2>
              <p>Copy <code>.env.example</code> to <code>.env</code> when you are ready to connect an external database or webhook:</p>
              ${codeBlock(
                ".env",
                `ENIXERA_DB_BACKEND=sqlite
ENIXERA_STATE_DB=./data/enixera_state.db

# Optional PostgreSQL / Supabase
# ENIXERA_DB_BACKEND=postgres
# DATABASE_URL=postgresql://user:pass@host:5432/enixera_sec?sslmode=require

# Optional Slack / Discord / Telegram Alert Relay
# ENIXERA_ALERT_WEBHOOK_URL=https://hooks.example.com/secbot`
              )}
            `,
          },
          {
            route: "/learn/0.3/quickstart",
            title: "Quickstart",
            summary: "Run your first read-only audit, inspect MITRE risk scores, and open the Real-Time SOC Console in under 5 minutes.",
            html: `
              <h1>Quickstart</h1>
              <p class="lead">Go from a fresh clone to a live defensive SOC console and your first MITRE-mapped host report in four commands.</p>

              <h2>1. Verify Your Storage Backend</h2>
              <p>By default, Enixera-Sec-Bot initializes a standalone SQLite WAL database automatically on first run:</p>
              ${codeBlock(
                "Terminal",
                `enixera-sec-bot --json db status`
              )}

              <h2>2. Run a Read-Only Host Posture Audit</h2>
              <p>Inspect listening ports, risky public binds, SSH/web configs, and baseline hardening gaps without touching any system state:</p>
              ${codeBlock(
                "Terminal",
                `enixera-sec-bot --json audit host --profile linux-server --save-db`
              )}

              <h2>3. Add Your First Server to the Encrypted Vault</h2>
              <p>Store a remote server target with Postman-style variables and test TCP + SSH reachability:</p>
              ${codeBlock(
                "Terminal",
                `enixera-sec-bot --json env set \\
  --name Prod-API-01 \\
  --host 10.0.10.25 \\
  --port 22 \\
  --user ubuntu \\
  --auth-type key \\
  --key-path ~/.ssh/id_ed25519 \\
  --profile web-api \\
  --var LOG_DIR=/var/log/nginx \\
  --activate

enixera-sec-bot --json env list`
              )}

              <h2>4. Launch the Real-Time SOC Console</h2>
              <p>Start the local dark-luxury dashboard on loopback port <code>4788</code>:</p>
              ${codeBlock(
                "Terminal",
                `enixera-sec-bot dashboard --host 127.0.0.1 --port 4788`
              )}

              ${callout(
                "tip",
                "Next Step",
                "<p>Ready to index 12,000+ detection rules? Continue to <a href='#/learn/0.3/tutorial/mitre-rules'>Tutorial 1: MITRE ATT&amp;CK Rules</a>.</p>"
              )}
            `,
          },
        ],
      },
      {
        key: "tutorial",
        title: "Tutorial",
        items: [
          {
            route: "/learn/0.3/tutorial/mitre-rules",
            title: "1. MITRE ATT&CK Rules",
            summary: "Ingest open-source Sigma, Elastic, Splunk, and Panther rules into SQLite FTS5 and compute tactic blind spots.",
            html: `
              <h1>1. MITRE ATT&amp;CK Rules Catalog</h1>
              <p class="lead">Build an offline, sub-millisecond SQLite FTS5 search index over 12,000+ open-source MITRE ATT&amp;CK detection rules.</p>

              <h2>Supported Rule Ecosystems</h2>
              <table>
                <thead><tr><th>Source</th><th>Focus Area</th><th>Format</th></tr></thead>
                <tbody>
                  <tr><td><strong>Sigma</strong></td><td>Cross-SIEM Linux/Windows/Cloud behavioral detections</td><td>YAML</td></tr>
                  <tr><td><strong>Elastic Security</strong></td><td>Endpoint, Auditd, Sysmon, Kubernetes &amp; Cloud rules</td><td>TOML</td></tr>
                  <tr><td><strong>Splunk Security Content</strong></td><td>Enterprise server, identity, and lateral movement SPL</td><td>YAML / SPL</td></tr>
                  <tr><td><strong>Anvilogic / Panther / Sublime</strong></td><td>Cloud, Python detections, and email/identity vectors</td><td>YAML / Python</td></tr>
                </tbody>
              </table>

              <h2>Ingest Your Workbook</h2>
              <p>Download any Rulehound-compatible MITRE ATT&amp;CK Detection Rules <code>.xlsx</code> workbook into <code>data/</code> and index it once:</p>
              ${codeBlock(
                "Ingest into SQLite FTS5",
                `enixera-sec-bot --json rules ingest --xlsx ./data/mitre_rules.xlsx
enixera-sec-bot --json rules stats`
              )}

              <h2>Search &amp; Coverage Matrix</h2>
              <p>Filter by natural-language query, MITRE technique ID, severity, or server profile (<code>linux-server</code>, <code>windows-server</code>, <code>container-k8s</code>, <code>web-api</code>):</p>
              ${codeBlock(
                "Search & Blind-Spot Analysis",
                `# Search Linux SSH brute-force rules
enixera-sec-bot --json rules search -q "ssh brute force" --profile linux-server --min-severity high

# Inspect exact rule & fetch upstream YAML from GitHub
enixera-sec-bot --json rules show 1042 --fetch-source

# Compute tactic coverage & blind spots for your server role
enixera-sec-bot --json rules coverage --profile container-k8s`
              )}
            `,
          },
          {
            route: "/learn/0.3/tutorial/host-and-logs",
            title: "2. Host & Log Hunting",
            summary: "Run read-only posture audits, hunt logs with 57 MITRE & CVE signatures, and review the PaperCut, ActiveMQ, Anacron, Proxmox VE, RSA, Samba, Windows SMB & supply-chain advisories.",
            html: `
              <h1>2. Host Audits &amp; Log Threat Hunting</h1>
              <p class="lead">Inspect live or offline server posture and scan authentication, ActiveMQ/Rocket RTE/Anacron/PyPI-npm supply-chain, Proxmox VE/RSA/Samba, Windows SMB/IIS/Exchange, Apple BoringSSL, Nginx/Tomcat/PHP/Java/Node.js 26, PaperCut, Trellix HX, Linux NFS, MongoDB Ops Manager, ServiceNow, and enterprise logs for 57 high-signal MITRE ATT&amp;CK &amp; CVE attack patterns.</p>

              <h2>Local Read-Only Posture Audit</h2>
              <p>Checks listening sockets, risky public port exposures (e.g. Redis <code>6379</code>, Docker <code>2375</code>, MongoDB <code>27017</code>, SMB <code>445</code>), Windows IIS / .NET Framework patch posture (<strong>NemesIIS CVE-2026-142748</strong> &amp; <strong>IIS2Bleed CVE-2026-145705</strong>), and optional config directories (<code>sshd_config</code>, Nginx, <code>docker-compose.yml</code>, and <code>package.json</code> for <strong>React2Shell CVE-2025-55182</strong>):</p>
              ${codeBlock(
                "Audit Local Host + Config Directory",
                `enixera-sec-bot --json audit host \\
  --profile linux-server \\
  --config-dir /etc/ssh \\
  --save-db`
              )}

              <h2>57-Signature Log &amp; CVE Threat Hunter</h2>
              <p>Detect SSH brute force, root logins, <code>/dev/tcp</code> reverse shells, <code>curl | sh</code> droppers, encoded PowerShell, SQLi, path traversal, webshells, crypto miners, plus targeted server CVE hunting:</p>
              <ul>
                <li><strong>Windows IIS / ASP.NET:</strong> <strong>NemesIIS (<code>CVE-2026-142748</code>)</strong> malformed ASP.NET URIs &amp; <code>w3wp.exe</code> compiler/shell spawns; <strong>IIS2Bleed (<code>CVE-2026-145705</code>)</strong> 8.3 shortname/Range probes.</li>
                <li><strong>NGINX2Root (<code>CVE-2026-123007</code> / <code>CVE-2026-123633</code> / <code>CVE-2026-123634</code>):</strong> NGINX <code>&lt; 1.30.7</code> / <code>&lt; 1.31.9</code> HTTP/2 &amp; resolver RCE checks + worker SIGSEGV crash probes.</li>
                <li><strong>React / Next.js &amp; Tomcat:</strong> <strong>React2Shell (<code>CVE-2025-55182</code>)</strong> RSC payload markers &amp; <code>package.json</code> checks; Tomcat partial <code>PUT</code> JSP uploads.</li>
                <li><strong>Redis, PostgreSQL, K8s &amp; OpenSSH:</strong> Redis (<code>CVE-2026-25243</code>, <code>CVE-2025-49844</code> RediShell), PostgreSQL (<code>CVE-2026-6460</code>, <code>CVE-2026-2005</code> pgcrypto), Kubernetes Control Plane (<code>CVE-2026-124275</code>, <code>CVE-2026-126533</code>), and OpenSSH <strong>regreSSHion (<code>CVE-2024-6387</code>)</strong>.</li>
                <li><strong>Dec 21–22, 2026 CISA KEV &amp; Enterprise Suite:</strong> OpenPanel (<code>CVE-2026-156530</code> &lt; 3.38.0), Oracle24Shell (<code>CVE-2026-127507</code> &lt; 19.33 / 23.26.4), Fortinet FortiWeb (<code>CVE-2026-142383</code>), Cisco ASA/FTD (<code>CVE-2026-131524</code>), Mitel MiCollab (<code>CVE-2026-155120</code>/<code>155121</code>), SAP NetWeaver (<code>CVE-2026-120017</code>), VMware vCenter (<code>CVE-2026-123903</code>), and ONLYOFFICE (<code>CVE-2026-142119</code>).</li>
              </ul>
              ${codeBlock(
                "Hunt Multiple Logs",
                `enixera-sec-bot --json hunt /var/log/auth.log /var/log/nginx/access.log --max-lines 50000`
              )}

              <h2>Windows IIS &amp; NemesIIS Autohunt Advisory (ThaiCERT Dec 15, 2026)</h2>
              <p>In addition to <code>CVE-2026-142748</code> (CVSS 9.8) and <code>CVE-2026-105519</code>, <strong>v0.5.1</strong> adds read-only checks for the self-propagating <strong>NemesIIS Autohunt</strong> worm targeting exposed IIS / classic ASP.NET servers (Thailand listed among targeted countries):</p>
              <ul>
                <li><strong>IoC Log Signature (<code>SG-IIS-NEMESIIS-AUTOHUNT-IOC</code>):</strong> User-Agent <code>autohunt/1.0</code>, domain <code>x.trustx[.]cc</code> / <code>iispost.php</code>, tasks <code>WinDefUpd</code> / <code>WinDefUpdBoot</code>, hidden admin account <code>nmsadm</code>, and dropped filenames (<code>iis.exe</code>, <code>iisadmin.exe.exe</code>, <code>iisadmin.exe</code>, <code>dll.exe</code> — always verify path/signature/hash).</li>
                <li><strong>ASP.NET <code>web.config</code> Mitigations:</strong> Flags <code>urlLinePragmas="true"</code> and <code>Switch.System.IO.UseLegacyPathHandling=true</code> (temporary mitigations only; patching + full OS reboot required).</li>
                <li><strong>Local Admins &amp; Defender Exclusions:</strong> <code>collectors/collect_windows.ps1</code> gathers read-only <code>local_admins</code> and <code>defender_exclusions</code>.</li>
              </ul>
              <table>
                <thead><tr><th>Windows Server</th><th>.NET Framework</th><th>Dec 8, 2026 Security KB</th></tr></thead>
                <tbody>
                  <tr><td>Windows Server 2025</td><td>3.5 &amp; 4.8.1</td><td><code>KB5137282</code></td></tr>
                  <tr><td>Windows Server 2022</td><td>3.5 &amp; 4.8.1 / 4.8</td><td><code>KB5137284</code> / <code>KB5137287</code></td></tr>
                  <tr><td>Windows Server 2019</td><td>3.5 &amp; 4.8 / 4.7.2</td><td><code>KB5137289</code> / <code>KB5137290</code></td></tr>
                  <tr><td>Windows Server 2016</td><td>4.8 / 3.5–4.7.2</td><td><code>KB5137295</code> / <code>KB5134786</code></td></tr>
                </tbody>
              </table>
              ${callout(
                "warning",
                "Patching + Full OS Reboot Required",
                "<p>Install both the Dec 8 .NET Framework update above and the Dec 10 OOB IIS update (<code>CVE-2026-105519</code>), then perform a <strong>full OS reboot</strong> (App Pool recycle is insufficient) and rotate ASP.NET <code>machineKey</code> secrets.</p>"
              )}

              <h2>Windows IIS &amp; NemesIIS / IIS2Bleed Checks</h2>
              <p>On Windows hosts and offline Windows snapshots, Enixera-Sec-Bot automatically performs read-only checks for:</p>
              <ul>
                <li>IIS (<code>W3SVC</code>) + classic ASP.NET (.NET Framework 3.5 / 4.6.2–4.8.1) exposure without verified December 2026+ security hotfixes.</li>
                <li>Pending OS reboot flags after patching (recycling App Pools alone is insufficient for CVE-2026-142748).</li>
                <li>Suspicious child processes spawned by <code>w3wp.exe</code> (<code>csc.exe</code>, <code>vbc.exe</code>, <code>cmd.exe</code>, <code>powershell.exe</code>, <code>whoami.exe</code>).</li>
              </ul>

              <h2>Zero-Dependency Remote Snapshots</h2>
              <p>When SSH is disabled or servers sit in an air-gapped VPC, run the zero-dependency collector on the target host and analyze the resulting JSON offline:</p>
              ${tabGroup([
                {
                  label: "Linux Target",
                  file: "collectors/collect_linux.sh",
                  code: `# On remote Linux server (read-only, zero Python required)
bash collectors/collect_linux.sh > edge-node-01.json

# On your workstation
enixera-sec-bot --json audit snapshot edge-node-01.json --profile linux-server`,
                },
                {
                  label: "Windows Target",
                  file: "collectors/collect_windows.ps1",
                  code: `# On remote Windows Server (read-only PowerShell)
pwsh -File collectors/collect_windows.ps1 -OutFile win-app-01.json

# On your workstation
enixera-sec-bot --json audit snapshot win-app-01.json --profile windows-server`,
                },
              ])}
            `,
          },
          {
            route: "/learn/0.3/tutorial/postman-env-vault",
            title: "3. Postman SSH Env Vault",
            summary: "Manage multi-server SSH credentials and {{VARIABLE}} templates with Fernet AES-128 encryption and Postman v2 import/export.",
            html: `
              <h1>3. Postman-Style Server &amp; SSH Env Vault</h1>
              <p class="lead">Organize staging and production server targets just like Postman Environments — with Fernet AES-128 encryption at rest and masked JSON import/export.</p>

              ${callout(
                "security",
                "Local Cryptographic Isolation",
                "<p>Secrets are encrypted locally using <code>cryptography.fernet</code> (AES-128-CBC + HMAC-SHA256) with a key stored in <code>.enixera_vault/.vault.key</code> (chmod <code>0600</code>). Plaintext passwords are never written to disk, logs, or external BYODB backends.</p>"
              )}

              <h2>Create &amp; Test Server Environments</h2>
              ${codeBlock(
                "CLI Vault Workflow",
                `# Save a server environment with custom + secret variables
enixera-sec-bot --json env set \\
  --name Prod-Edge-01 \\
  --host 198.51.100.20 \\
  --port 22 \\
  --user secops \\
  --auth-type key \\
  --key-path ~/.ssh/secops_ed25519 \\
  --profile linux-server \\
  --var NGINX_CONF=/etc/nginx/nginx.conf \\
  --secret-var API_HEALTH_TOKEN=tok_example_secret

# Safe TCP + SSH handshake probe
enixera-sec-bot --json env test env-prod-edge-01

# Run read-only remote SSH audit (never modifies remote files)
enixera-sec-bot --json env audit-ssh env-prod-edge-01`
              )}

              <h2>Postman v2.1 Import &amp; Export</h2>
              <p>Share non-secret server environment templates with teammates using standard Postman Environment JSON (secrets are redacted automatically by default):</p>
              ${codeBlock(
                "Postman Compatibility",
                `# Export redacted Postman Environment JSON
enixera-sec-bot env export-postman env-prod-edge-01 --out ./prod-edge.postman_environment.json

# Import an existing Postman Environment into the encrypted vault
enixera-sec-bot --json env import-postman ./prod-edge.postman_environment.json`
              )}
            `,
          },
          {
            route: "/learn/0.3/tutorial/rea-triage",
            title: "4. REA Artifact Triage",
            summary: "Statically inspect suspicious Linux ELF, Windows PE, macOS Mach-O, JS/Electron bundles, and .NET assemblies.",
            html: `
              <h1>4. REA Static Artifact Triage</h1>
              <p class="lead">Triage suspicious binaries, npm/Electron bundles, and .NET assemblies statically before allowing them onto production servers.</p>

              <h2>How REA Triage Works</h2>
              <p>Enixera-Sec-Bot pairs static indicator scanning (hardcoded C2 URLs, obfuscated <code>eval</code>/<code>child_process</code> hooks, credential-harvester paths, reverse-shell payloads) with optional deep analysis via <code>morluto/rea</code>.</p>
              ${codeBlock(
                "Triage a Suspicious Artifact",
                `# Check if REA CLI is available
enixera-sec-bot --json rea status

# Auto-detect binary / JS / Electron / .NET artifact type
enixera-sec-bot --json rea triage ./suspect_bundle.js --mode auto

# Combine Host Audit + Log Hunt + Artifact Triage into one report
enixera-sec-bot --json investigate \\
  --profile linux-server \\
  --log /var/log/auth.log \\
  --artifact ./suspect_worker.bin \\
  --save-prefix ./reports/incident_01`
              )}

              ${callout(
                "warning",
                "Static Analysis Only",
                "<p><code>rea triage</code> never executes untrusted binaries. Always perform dynamic execution inside a disposable, network-isolated sandbox.</p>"
              )}
            `,
          },
          {
            route: "/learn/0.3/tutorial/realtime-soc",
            title: "5. Real-Time SOC Console",
            summary: "Monitor 2-second live psutil sparklines, SSE log-watcher alerts, Postman Vault UI, and BYODB sync from your browser.",
            html: `
              <h1>5. Real-Time SOC Console</h1>
              <p class="lead">Stream live host metrics and real-time log alerts over Server-Sent Events (SSE) in a clean dark-luxury web interface.</p>

              <h2>Video Manual: All Console Menus (English &amp; Thai)</h2>
              <div class="video-demo-card">
                <div class="video-demo-header">
                  <span><strong>Console Demo Video (v0.4.0)</strong> · 48s Guided Walkthrough</span>
                  <span><a href="./assets/secguard_console_walkthrough_en_v2.mp4" download>Download EN MP4</a> · <a href="./assets/secguard_console_walkthrough_th_v2.mp4" target="_blank" rel="noopener">Switch to Thai Version (TH)</a></span>
                </div>
                <video class="video-demo-player" controls preload="metadata" playsinline>
                  <source src="./assets/secguard_console_walkthrough_en_v2.mp4" type="video/mp4" />
                </video>
              </div>
              <table>
                <thead><tr><th>Timestamp</th><th>Menu / Feature Covered</th></tr></thead>
                <tbody>
                  <tr><td><code>00:00</code></td><td>Real-Time Dashboard — 2s CPU/RAM sparklines, Risk Grade, and 12,007 MITRE rules feed breakdown</td></tr>
                  <tr><td><code>00:06</code></td><td>Servers &amp; Env Vault — Fernet-encrypted SSH profiles, <code>{{VAR}}</code> templates, and Postman JSON import</td></tr>
                  <tr><td><code>00:12</code></td><td>MITRE 12,007 Rules — Sub-second SQLite FTS5 search and upstream YAML/TOML rule inspection</td></tr>
                  <tr><td><code>00:18</code></td><td>Real-Time Log Watcher — Live SSE alert stream and simulated security test events</td></tr>
                  <tr><td><code>00:22</code></td><td>Host &amp; Snapshot Audit — Live progress/completion timer + NemesIIS (<code>CVE-2026-142748</code>) &amp; multi-CVE snapshot check</td></tr>
                  <tr><td><code>00:29</code></td><td>REA Artifact Triage — Static binary/script inspection with SHA-256, entropy, and live timing</td></tr>
                  <tr><td><code>00:41</code></td><td>Scheduled Scans &amp; DB Sync — Auto-loaded persisted scan history on tab switch + one-click database sync</td></tr>
                </tbody>
              </table>

              <h2>Start the Console</h2>
              ${codeBlock(
                "Launch with Live Log Watching",
                `enixera-sec-bot dashboard \\
  --host 127.0.0.1 \\
  --port 4788 \\
  --watch-log /var/log/auth.log \\
  --watch-log /var/log/nginx/access.log`
              )}

              <h2>Built-In Panels</h2>
              <ul>
                <li><strong>Overview</strong> — 2-second <code>psutil</code> CPU/Memory SVG sparklines, Disk &amp; Listening Port counters, one-click Read-Only Audit &amp; Scheduled Delta Scan, and Live Log Watcher alerts table.</li>
                <li><strong>Server &amp; SSH Vault</strong> — Visual Postman-style editor for servers, SSH keys/passwords, and <code>KEY=VALUE</code> / <code>secret:KEY=VALUE</code> variables with one-click TCP+SSH test and Postman export.</li>
                <li><strong>MITRE Rules</strong> — Instant FTS5 full-text explorer across your indexed detection catalog.</li>
                <li><strong>BYODB Storage</strong> — Inspect live connectivity, record counts, and trigger masked server metadata sync to your configured database.</li>
              </ul>

              <h2>HTTP API Endpoints</h2>
              <table>
                <thead><tr><th>Method &amp; Path</th><th>Purpose</th></tr></thead>
                <tbody>
                  <tr><td><code>GET /api/stream</code></td><td>SSE stream emitting <code>telemetry</code> (2s) and <code>alert</code> events</td></tr>
                  <tr><td><code>GET /api/status</code></td><td>Service version, catalog count, REA status, watcher &amp; DB health</td></tr>
                  <tr><td><code>POST /api/audit</code></td><td>Execute local read-only host audit</td></tr>
                  <tr><td><code>POST /api/schedule/run</code></td><td>Run versioned delta scan and persist to BYODB</td></tr>
                  <tr><td><code>GET /api/schedule/history</code></td><td>Auto-load persisted scheduled scan runs and risk deltas</td></tr>
                  <tr><td><code>GET / POST /api/envs</code></td><td>List or upsert Fernet-encrypted Postman environments</td></tr>
                  <tr><td><code>GET /api/db/status</code></td><td>Check BYODB backend connectivity and stored counts</td></tr>
                </tbody>
              </table>
            `,
          },
          {
            route: "/learn/0.3/tutorial/byodb",
            title: "6. Connect Your Own DB",
            badge: "BYODB",
            summary: "Plug Enixera-Sec-Bot into SQLite, PostgreSQL, Supabase, any HTTP/NoSQL API, or Slack/Discord Webhooks.",
            html: `
              <h1>6. Connect Your Own Database (BYODB)</h1>
              <p class="lead">Enixera-Sec-Bot is 100% standalone. Keep zero-config SQLite locally, or point <code>ENIXERA_DB_BACKEND</code> at your own PostgreSQL, Supabase, HTTP/NoSQL API, or Webhook relay.</p>

              <h2>Data Boundary &amp; Zero-Secret Guarantee</h2>
              ${BYODB_SVG}

              <h2>Choose Your Storage Backend</h2>
              <p>Select a backend tab below for drop-in configuration:</p>
              ${tabGroup([
                {
                  label: "SQLite (Default)",
                  file: ".env (Zero-Config Local WAL)",
                  code: `ENIXERA_DB_BACKEND=sqlite
ENIXERA_STATE_DB=./data/enixera_state.db

# Verify health & auto-created tables
enixera-sec-bot --json db status`,
                },
                {
                  label: "PostgreSQL / Supabase",
                  file: "Terminal + .env",
                  code: `# 1. Install PostgreSQL driver
pip install -e ".[postgres]"

# 2. Apply the included migration SQL once
psql "$DATABASE_URL" -f migrations/001_init_postgres.sql

# 3. Configure .env
ENIXERA_DB_BACKEND=postgres
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@db.example.com:5432/enixera_sec?sslmode=require

# 4. Verify & sync masked server metadata
enixera-sec-bot --json db status
enixera-sec-bot --json db sync-servers`,
                },
                {
                  label: "HTTP / NoSQL REST",
                  file: ".env (Custom REST / Document DB)",
                  code: `ENIXERA_DB_BACKEND=http-nosql
ENIXERA_DB_HTTP_URL=https://api.yourdomain.com/secbot-db
ENIXERA_DB_HTTP_TOKEN=your_bearer_token_here

# Expected endpoints on your API:
#   GET /health              -> 200 {"ok": true}
#   PUT /col/{collection}/{id}  body: {"doc": {...}}

enixera-sec-bot --json db status`,
                },
                {
                  label: "Webhook Relay",
                  file: ".env (Slack / Discord / Telegram)",
                  code: `# Works alongside ANY DB backend for High/Critical alerts
ENIXERA_ALERT_WEBHOOK_URL=https://hooks.yourdomain.com/enixera-alerts
ENIXERA_ALERT_WEBHOOK_SECRET=optional_shared_header_secret

# Send a test JSON event
enixera-sec-bot --json db test-webhook

# Enable webhook dispatch on scheduled scans
enixera-sec-bot --json schedule-run --webhook`,
                },
              ])}

              <h2>PostgreSQL Schema Summary</h2>
              <p>Running <code>migrations/001_init_postgres.sql</code> creates four indexed tables:</p>
              <ul>
                <li><code>secbot_servers</code> — Masked environment inventory (host, SSH port, user, profile, OS — never passwords).</li>
                <li><code>secbot_scans</code> — Scheduled &amp; manual scan history with risk score, letter grade, delta, and JSONB severity counts.</li>
                <li><code>secbot_alerts</code> — Deduplicated MITRE ATT&amp;CK findings and real-time log watcher alerts.</li>
                <li><code>secbot_kv</code> — Lightweight JSONB key-value store for custom policy baselines and dashboard metadata.</li>
              </ul>
            `,
          },
          {
            route: "/learn/0.3/tutorial/deploy",
            title: "7. Deploying",
            badge: "Guide",
            summary: "Deploy Enixera-Sec-Bot in production with systemd, Docker Compose, reverse-proxy auth, scheduled scans, and GitHub Pages.",
            html: `
              <h1>7. Deploying</h1>
              <p class="lead">Take Enixera-Sec-Bot from local development to hardened production infrastructure — including systemd, Docker Compose, reverse-proxy authentication, scheduled audits, and publishing these docs to GitHub Pages.</p>

              ${callout(
                "warning",
                "Never Expose Port 4788 Directly to the Public Internet",
                "<p>Always bind the SOC Console to <code>127.0.0.1:4788</code> and place it behind a TLS reverse proxy (Caddy, Nginx, or Cloudflare Access / Zero Trust) with strong authentication or WireGuard/Tailscale private access.</p>"
              )}

              <h2>Production Deployment Targets</h2>
              <p>Choose your production runtime below:</p>
              ${tabGroup([
                {
                  label: "systemd (Linux)",
                  file: "/etc/systemd/system/enixera-sec-bot.service",
                  code: `[Unit]
Description=Enixera-Sec-Bot Real-Time SOC Console
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=secops
Group=secops
WorkingDirectory=/opt/Enixera-Sec-Bot
EnvironmentFile=/opt/Enixera-Sec-Bot/.env
ExecStart=/opt/Enixera-Sec-Bot/.venv/bin/enixera-sec-bot dashboard --host 127.0.0.1 --port 4788 --watch-log /var/log/auth.log
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/opt/Enixera-Sec-Bot/data /opt/Enixera-Sec-Bot/.enixera_vault /opt/Enixera-Sec-Bot/reports

[Install]
WantedBy=multi-user.target`,
                },
                {
                  label: "Docker Compose",
                  file: "docker-compose.yml",
                  code: `services:
  enixera-sec-bot:
    build: .
    container_name: enixera-sec-bot
    restart: unless-stopped
    ports:
      - "127.0.0.1:4788:4788"
    env_file:
      - .env
    volumes:
      - ./data:/app/data
      - ./.enixera_vault:/app/.enixera_vault
      - ./reports:/app/reports
      - /var/log:/host_logs:ro
    command: >
      enixera-sec-bot dashboard
      --host 0.0.0.0
      --port 4788
      --watch-log /host_logs/auth.log`,
                },
                {
                  label: "Caddy TLS Proxy",
                  file: "Caddyfile",
                  code: `soc.yourdomain.com {
    basic_auth {
        # Generate hash with: caddy hash-password
        secops $2a$14$REPLACE_WITH_BCRYPT_HASH
    }
    reverse_proxy 127.0.0.1:4788 {
        flush_interval -1   # Required for real-time SSE streams
    }
}`,
                },
                {
                  label: "Nginx TLS Proxy",
                  file: "/etc/nginx/sites-available/enixera-soc.conf",
                  code: `server {
    listen 443 ssl http2;
    server_name soc.yourdomain.com;

    auth_basic "Enixera-Sec-Bot SOC";
    auth_basic_user_file /etc/nginx/.htpasswd_soc;

    location / {
        proxy_pass http://127.0.0.1:4788;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;       # Keep SSE streaming real-time
        proxy_read_timeout 3600s;
    }
}`,
                },
              ])}

              <h2>Automated Daily Scans (Cron &amp; Task Scheduler)</h2>
              <p>Scheduled runs automatically create versioned reports (<code>_v1</code>, <code>_v2</code>, ...) without overwriting historical baselines, compute risk deltas, save to your BYODB backend, and notify your webhook on High/Critical drift:</p>
              ${tabGroup([
                {
                  label: "Linux Cron",
                  file: "crontab -e",
                  code: `# Daily read-only audit at 08:30 with risk-delta tracking & webhook alert
30 8 * * * cd /opt/Enixera-Sec-Bot && /opt/Enixera-Sec-Bot/.venv/bin/enixera-sec-bot --json schedule-run --profile linux-server --webhook >> /var/log/enixera-cron.log 2>&1`,
                },
                {
                  label: "Windows Task Scheduler",
                  file: "PowerShell",
                  code: `$action = New-ScheduledTaskAction -Execute "C:\\opt\\Enixera-Sec-Bot\\.venv\\Scripts\\enixera-sec-bot.exe" -Argument "--json schedule-run --profile windows-server --webhook"
$trigger = New-ScheduledTaskTrigger -Daily -At 08:30AM
Register-ScheduledTask -TaskName "EnixeraSecBotDailyAudit" -Action $action -Trigger $trigger -RunLevel Limited`,
                },
              ])}

              <h2>Publishing Docs to GitHub Pages (github.io)</h2>
              <p>This repository ships with a zero-build static documentation site in <code>docs/</code> and a ready-to-run workflow at <code>.github/workflows/pages.yml</code>:</p>
              <ol>
                <li>Create a new public repository named <code>Enixera-Sec-Bot</code> under your GitHub user or organization.</li>
                <li>Push the pre-initialized <code>main</code> branch:</li>
              </ol>
              ${codeBlock(
                "Publish to GitHub & GitHub Pages",
                `git remote add origin https://github.com/<your-org>/Enixera-Sec-Bot.git
git push -u origin main`
              )}
              <ol start="3">
                <li>In GitHub, open <strong>Settings &rarr; Pages &rarr; Build and deployment</strong> and set <strong>Source</strong> to <strong>GitHub Actions</strong>.</li>
                <li>GitHub Actions runs <code>Deploy Documentation to GitHub Pages</code> automatically and publishes live at <code>https://&lt;your-org&gt;.github.io/Enixera-Sec-Bot/</code>.</li>
              </ol>

              ${callout(
                "tip",
                "Zero Build Step Needed",
                "<p>Because <code>docs/</code> is pure static HTML/CSS/JS with <code>docs/.nojekyll</code> and hash routing (<code>#/learn/0.3/...</code>), GitHub Pages deploys in under 20 seconds with zero Node or Rust build toolchain requirements.</p>"
              )}
            `,
          },
        ],
      },
      {
        key: "reference",
        title: "Reference",
        items: [
          {
            route: "/learn/0.3/reference/cli-mcp",
            title: "CLI & MCP Tools",
            summary: "Complete CLI command matrix and Stdio JSON-RPC 2.0 MCP Server integration guide.",
            html: `
              <h1>CLI &amp; MCP Server Reference</h1>
              <p class="lead">Automate defensive security workflows from scripts, CI pipelines, or MCP-compatible AI assistants.</p>

              <h2>CLI Command Matrix</h2>
              <table>
                <thead><tr><th>Command</th><th>Description</th></tr></thead>
                <tbody>
                  <tr><td><code>enixera-sec-bot rules ingest --xlsx &lt;file&gt;</code></td><td>Build local SQLite FTS5 catalog from MITRE workbook</td></tr>
                  <tr><td><code>enixera-sec-bot rules search -q &lt;text&gt;</code></td><td>Full-text search rules by tactic, technique, severity, or profile</td></tr>
                  <tr><td><code>enixera-sec-bot rules coverage --profile &lt;p&gt;</code></td><td>Compute MITRE tactic coverage and blind-spot telemetry guidance</td></tr>
                  <tr><td><code>enixera-sec-bot audit host [--save-db]</code></td><td>Run read-only local host posture audit</td></tr>
                  <tr><td><code>enixera-sec-bot audit snapshot &lt;file.json&gt;</code></td><td>Analyze offline zero-dependency remote collector JSON</td></tr>
                  <tr><td><code>enixera-sec-bot hunt &lt;log_paths...&gt;</code></td><td>Scan logs against 18 MITRE ATT&amp;CK attack signatures</td></tr>
                  <tr><td><code>enixera-sec-bot rea triage &lt;artifact&gt;</code></td><td>Statically triage binary, JS/Electron, or .NET artifact</td></tr>
                  <tr><td><code>enixera-sec-bot env set / list / test / audit-ssh</code></td><td>Manage encrypted Postman-style SSH environments</td></tr>
                  <tr><td><code>enixera-sec-bot db status / sync-servers</code></td><td>Verify and sync your Bring-Your-Own-DB backend</td></tr>
                  <tr><td><code>enixera-sec-bot schedule-run [--webhook]</code></td><td>Run versioned delta scan with BYODB &amp; webhook support</td></tr>
                  <tr><td><code>enixera-sec-bot dashboard --port 4788</code></td><td>Launch the Real-Time Dark-Luxury SOC Console</td></tr>
                </tbody>
              </table>

              <h2>MCP Server Configuration (10 Tools)</h2>
              <p>Register <code>enixera-sec-bot-mcp</code> in any MCP-compatible IDE or AI assistant:</p>
              ${codeBlock(
                "mcp_config.json",
                `{
  "mcpServers": {
    "enixera-sec-bot": {
      "command": "enixera-sec-bot-mcp",
      "args": [],
      "env": {
        "ENIXERA_DB_BACKEND": "sqlite",
        "ENIXERA_STATE_DB": "./data/enixera_state.db"
      }
    }
  }
}`
              )}

              <h3>Exposed MCP Tools</h3>
              <ul>
                <li><code>secbot_catalog_stats</code> · <code>secbot_search_rules</code> · <code>secbot_mitre_coverage</code></li>
                <li><code>secbot_audit_host</code> · <code>secbot_analyze_snapshot</code> · <code>secbot_scan_logs</code></li>
                <li><code>secbot_rea_triage</code> · <code>secbot_env_list</code> · <code>secbot_ssh_test</code> · <code>secbot_db_status</code></li>
              </ul>
            `,
          },
          {
            route: "/learn/0.3/reference/security-model",
            title: "Security & Privacy Model",
            summary: "Read-only guarantees, cryptographic vault specification, threat boundaries, and license terms.",
            html: `
              <h1>Security &amp; Privacy Model</h1>
              <p class="lead">Transparent defensive invariants engineered for safe operation on sensitive production infrastructure.</p>

              <h2>Core Security Invariants</h2>
              <ol>
                <li><strong>Read-Only by Construction</strong> — Host audits, remote collectors, and SSH audits inspect state without modifying firewalls, sysctl settings, user accounts, or service units.</li>
                <li><strong>Dry-Run Hardening Playbooks</strong> — Every remediation command is printed as an advisory playbook for human review and change-control approval.</li>
                <li><strong>Fernet AES-128 Secret Isolation</strong> — SSH passwords and secret environment variables are encrypted locally using <code>cryptography.fernet</code> and stripped automatically before any BYODB sync or Postman export.</li>
                <li><strong>Zero Telemetry / Zero Phone-Home</strong> — Enixera-Sec-Bot sends zero analytics or crash reports. Outbound traffic only occurs when you explicitly invoke upstream GitHub rule fetches, SSH probes, or configure your own external DB/Webhook.</li>
                <li><strong>Versioned Audit Trail</strong> — Scheduled scans never overwrite previous JSON/Markdown reports (<code>_v1</code>, <code>_v2</code>, ...).</li>
              </ol>

              <h2>Heuristic Disclaimer</h2>
              <p>Risk scores (0–100) and letter grades (A–F) are defensive prioritization heuristics derived from posture findings and log signatures. Always corroborate alerts with authoritative OS logs (<code>auditd</code>, Sysmon, cloud audit trails) and incident response procedures.</p>

              <h2>License &amp; Acceptable Use</h2>
              <p>Released under the <strong>Enixera Non-Commercial &amp; Lawful Defensive Use License</strong>:</p>
              <ul>
                <li><strong>Personal &amp; Internal Team Use Only</strong> — Permitted strictly for personal use and internal team defense on systems you own or have explicit authorization to audit.</li>
                <li><strong>No Misuse / Unlawful Use</strong> — Strictly prohibited from any malicious, offensive, or unauthorized activity.</li>
                <li><strong>No Commercial Use or Resale</strong> — Strictly prohibited from selling, reselling, commercial SaaS hosting, or for-profit exploitation.</li>
                <li><strong>Full Version</strong> — To unlock the Full Version or obtain a Commercial License, please contact the official <strong>Enixera Page</strong>.</li>
              </ul>
            `,
          },
        ],
      },
    ],
  };
})();
