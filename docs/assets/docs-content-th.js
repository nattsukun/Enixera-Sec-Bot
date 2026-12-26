/* Enixera-Sec-Bot Thai Documentation Corpus (12 Chapters · 100% Standalone · Zero PII) */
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
<svg viewBox="0 0 760 250" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="สถาปัตยกรรม Enixera-Sec-Bot แบบ Standalone">
  <defs>
    <marker id="arr-th" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/>
    </marker>
  </defs>
  <rect x="12" y="18" width="180" height="214" rx="10" fill="none" stroke="#38bdf8" stroke-width="1.5" stroke-dasharray="4 3"/>
  <text x="102" y="42" text-anchor="middle" fill="#38bdf8" font-size="11" font-weight="700">ช่องทางใช้งาน</text>
  <rect x="28" y="56" width="148" height="40" rx="7" fill="#162033" stroke="#2b3a55"/>
  <text x="102" y="80" text-anchor="middle" fill="#e6edf6" font-size="12" font-weight="600">CLI (enixera-sec-bot)</text>
  <rect x="28" y="110" width="148" height="40" rx="7" fill="#162033" stroke="#2b3a55"/>
  <text x="102" y="134" text-anchor="middle" fill="#e6edf6" font-size="12" font-weight="600">MCP Server (10 เครื่องมือ)</text>
  <rect x="28" y="164" width="148" height="44" rx="7" fill="#162033" stroke="#e5a93c"/>
  <text x="102" y="184" text-anchor="middle" fill="#e5a93c" font-size="12" font-weight="700">SOC Console (:4788)</text>
  <text x="102" y="199" text-anchor="middle" fill="#93a1b7" font-size="10">SSE Live + Postman Vault</text>

  <line x1="192" y1="125" x2="238" y2="125" stroke="#38bdf8" stroke-width="2" marker-end="url(#arr-th)"/>

  <rect x="242" y="18" width="256" height="214" rx="10" fill="none" stroke="#e5a93c" stroke-width="1.5"/>
  <text x="370" y="42" text-anchor="middle" fill="#e5a93c" font-size="11" font-weight="700">แกนความปลอดภัยเชิงรับ</text>
  <rect x="258" y="56" width="224" height="34" rx="6" fill="#162033" stroke="#2b3a55"/>
  <text x="370" y="77" text-anchor="middle" fill="#e6edf6" font-size="11.5">12,000+ MITRE ATT&amp;CK SQLite FTS5</text>
  <rect x="258" y="98" width="224" height="34" rx="6" fill="#162033" stroke="#2b3a55"/>
  <text x="370" y="119" text-anchor="middle" fill="#e6edf6" font-size="11.5">ตรวจ Host แบบ Read-Only + ล่า Log</text>
  <rect x="258" y="140" width="224" height="34" rx="6" fill="#162033" stroke="#2b3a55"/>
  <text x="370" y="161" text-anchor="middle" fill="#e6edf6" font-size="11.5">Fernet AES-128 SSH &amp; Env Vault</text>
  <rect x="258" y="182" width="224" height="34" rx="6" fill="#162033" stroke="#2b3a55"/>
  <text x="370" y="203" text-anchor="middle" fill="#e6edf6" font-size="11.5">REA Static Artifact Triage</text>

  <line x1="498" y1="125" x2="544" y2="125" stroke="#38bdf8" stroke-width="2" marker-end="url(#arr-th)"/>

  <rect x="548" y="18" width="198" height="214" rx="10" fill="none" stroke="#34d399" stroke-width="1.5"/>
  <text x="647" y="42" text-anchor="middle" fill="#34d399" font-size="11" font-weight="700">ต่อ DB ของคุณเอง (BYODB)</text>
  <rect x="564" y="56" width="166" height="34" rx="6" fill="#132622" stroke="#34d399"/>
  <text x="647" y="77" text-anchor="middle" fill="#34d399" font-size="11.5" font-weight="600">SQLite WAL (ค่าเริ่มต้น)</text>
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
<svg viewBox="0 0 760 200" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="ขอบเขตความปลอดภัย BYODB">
  <rect x="16" y="24" width="215" height="152" rx="10" fill="#161c29" stroke="#e5a93c" stroke-width="1.6"/>
  <text x="123" y="50" text-anchor="middle" fill="#e5a93c" font-size="12" font-weight="700">LOCAL FERNET VAULT</text>
  <text x="123" y="74" text-anchor="middle" fill="#e6edf6" font-size="11">.enixera_vault/environments.json</text>
  <text x="123" y="98" text-anchor="middle" fill="#93a1b7" font-size="10.5">รหัสผ่าน SSH และ secret vars</text>
  <text x="123" y="116" text-anchor="middle" fill="#93a1b7" font-size="10.5">เข้ารหัส AES-128 + HMAC</text>
  <rect x="42" y="132" width="162" height="28" rx="6" fill="rgba(248,113,113,0.16)" stroke="#f87171"/>
  <text x="123" y="150" text-anchor="middle" fill="#f87171" font-size="10.5" font-weight="700">ห้ามส่งออกนอกเครื่องเด็ดขาด</text>

  <rect x="275" y="42" width="190" height="116" rx="10" fill="#162033" stroke="#38bdf8" stroke-width="1.6"/>
  <text x="370" y="70" text-anchor="middle" fill="#38bdf8" font-size="12" font-weight="700">db_adapter.py</text>
  <text x="370" y="94" text-anchor="middle" fill="#e6edf6" font-size="11">ตัดรหัสผ่าน/ความลับออกอัตโนมัติ</text>
  <text x="370" y="114" text-anchor="middle" fill="#93a1b7" font-size="10.5">บันทึกเฉพาะ metadata, risk score</text>
  <text x="370" y="132" text-anchor="middle" fill="#93a1b7" font-size="10.5">และ MITRE alerts</text>

  <rect x="510" y="24" width="234" height="152" rx="10" fill="#132622" stroke="#34d399" stroke-width="1.6"/>
  <text x="627" y="50" text-anchor="middle" fill="#34d399" font-size="12" font-weight="700">ฐานข้อมูลของคุณ</text>
  <text x="627" y="78" text-anchor="middle" fill="#e6edf6" font-size="11">secbot_servers (masked)</text>
  <text x="627" y="102" text-anchor="middle" fill="#e6edf6" font-size="11">secbot_scans (risk + delta)</text>
  <text x="627" y="126" text-anchor="middle" fill="#e6edf6" font-size="11">secbot_alerts (MITRE IDs)</text>
  <text x="627" y="154" text-anchor="middle" fill="#34d399" font-size="10.5">SQLite · Postgres · HTTP · Webhook</text>

  <line x1="231" y1="100" x2="273" y2="100" stroke="#e5a93c" stroke-width="1.8" stroke-dasharray="4 3"/>
  <line x1="465" y1="100" x2="508" y2="100" stroke="#34d399" stroke-width="2"/>
</svg>
</div>`;

  window.ENIXERA_DOCS_TH = {
    version: "0.5.10",
    sections: [
      {
        key: "getting-started",
        title: "เริ่มต้นใช้งาน",
        items: [
          {
            route: "/learn/0.3/overview",
            title: "ภาพรวมระบบ",
            summary: "สถาปัตยกรรม หลักการ Read-Only และความสามารถแบบ Standalone",
            html: `
              <h1>คู่มือ Enixera-Sec-Bot</h1>
              <p class="lead">AI Server Security CLI, MCP Server และ Real-Time SOC Console แบบ Open-Source 100% Standalone พร้อมระบบต่อฐานข้อมูลของคุณเอง (Bring-Your-Own-DB)</p>

              ${callout(
                "security",
                "Zero Lock-In · Read-Only 100%",
                "<p>Enixera-Sec-Bot ทำงานแบบ Standalone เต็มรูปแบบ ไม่ผูกกับระบบคลาวด์ใดๆ การสแกนเครื่องและ SSH เป็นแบบอ่านอย่างเดียว ไม่แก้ไฟล์ระบบ Firewall หรือ User ของเซิร์ฟเวอร์โดยพลการ</p>"
              )}

              <div class="feature-grid">
                <div class="feature-card">
                  <h4>12,000+ กฎ MITRE ATT&amp;CK</h4>
                  <p>จัดดัชนีกฎตรวจจับจาก Sigma, Elastic, Splunk, Anvilogic, Sublime และ Panther ลง SQLite FTS5 ค้นหาในเสี้ยววินาที</p>
                </div>
                <div class="feature-card">
                  <h4>Postman-Style SSH Env Vault</h4>
                  <p>จัดการ Server, SSH Port, Key, Password และตัวแปร <code>{{VARIABLE}}</code> เข้ารหัสในเครื่องด้วย Fernet AES-128</p>
                </div>
                <div class="feature-card">
                  <h4>ต่อฐานข้อมูลเองได้ (BYODB)</h4>
                  <p>เริ่มต้นด้วย SQLite WAL ได้ทันที หรือสลับไปต่อ PostgreSQL, Supabase, HTTP/NoSQL API หรือ Webhook ได้ตลอดเวลา</p>
                </div>
                <div class="feature-card">
                  <h4>CLI + MCP + Live SOC Console</h4>
                  <p>สั่งงานผ่าน Terminal, เชื่อมต่อ AI Agent ผ่าน Stdio MCP (10 เครื่องมือ) หรือดูกราฟสดทุก 2 วินาทีบนเบราว์เซอร์</p>
                </div>
              </div>

              <h2>ภาพรวมสถาปัตยกรรม</h2>
              <p>ทุกความสามารถของ Enixera-Sec-Bot เชื่อมต่อกันผ่านโครงสร้าง 3 ชั้นแบบแยกอิสระ:</p>
              ${ARCH_SVG}

              <h2>วิดีโอแนะนำการใช้งาน SOC Console (48 วินาที · พากย์ไทย / อังกฤษ)</h2>
              <div class="video-demo-card">
                <div class="video-demo-header">
                  <span><strong>Interactive Walkthrough</strong> · Real-Time SOC Console v0.4.0 (ครบ 7 เมนู)</span>
                  <span>เสียงพากย์ไทย + ซับไทยฝังในคลิป · <a href="./assets/secguard_console_walkthrough_en_v2.mp4" target="_blank" rel="noopener">ดูเวอร์ชันภาษาอังกฤษ (EN)</a></span>
                </div>
                <video class="video-demo-player" controls preload="metadata" playsinline>
                  <source src="./assets/secguard_console_walkthrough_th_v2.mp4" type="video/mp4" />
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
              <p>ดูรายละเอียดแต่ละเมนู ตัวจับเวลาสด และ API เพิ่มเติมได้ที่ <a href="#/learn/0.3/tutorial/realtime-soc">5. Real-Time SOC Console</a></p>

              <h2>เหมาะกับใคร?</h2>
              <ul>
                <li><strong>ทีม DevSecOps &amp; SRE</strong> ที่ต้องการตรวจความเสี่ยงเซิร์ฟเวอร์แบบเบาเครื่อง ไม่ต้องลง Kernel Agent</li>
                <li><strong>ผู้สร้าง AI Agent</strong> ที่ต้องการเชื่อม MCP Server หรืออ่านผล <code>--json</code> เพื่อทำ Defensive Triage อัตโนมัติ</li>
                <li><strong>องค์กรที่ Self-Host เอง</strong> และต้องการเก็บข้อมูลสแกนลง PostgreSQL, Supabase หรือ SQLite ของตัวเองโดยไม่ส่งออกนอกเครือข่าย</li>
              </ul>
            `,
          },
          {
            route: "/learn/0.3/installation",
            title: "การติดตั้ง",
            summary: "ติดตั้งบน Linux, macOS, Windows หรือ Docker พร้อม Driver เสริมสำหรับ SSH และ PostgreSQL",
            html: `
              <h1>การติดตั้ง (Installation)</h1>
              <p class="lead">Enixera-Sec-Bot ใช้ Python 3.10+ และติดตั้งใน Virtual Environment ได้ทันทีพร้อมตัวเลือกสำหรับ SSH และ PostgreSQL</p>

              <h2>ติดตั้งแพ็กเกจ</h2>
              <p>เลือกแพลตฟอร์มของคุณจากแท็บด้านล่าง:</p>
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

# ตรวจสอบเวอร์ชัน
enixera-sec-bot --version`,
                },
                {
                  label: "Windows (PowerShell)",
                  file: "powershell",
                  code: `git clone https://github.com/nattsukun/Enixera-Sec-Bot.git
cd Enixera-Sec-Bot

python -m venv .venv
.\\.venv\\Scripts\\Activate.ps1

# Core + SSH + PostgreSQL
python -m pip install -e ".[ssh,postgres]"

# ตรวจสอบ CLI
enixera-sec-bot --version`,
                },
                {
                  label: "Minimal (SQLite เท่านั้น)",
                  file: "bash",
                  code: `# ติดตั้งแบบเบาที่สุด ไม่ต้องลง DB driver ภายนอก
pip install -e .

# ใช้งานด้วย local SQLite WAL ทันที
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

              <h2>เสริม: Reverse Engineer Anything (REA)</h2>
              <p>หากต้องการวิเคราะห์ Binary, JS/Electron และ .NET Assembly แบบ Static ให้ติดตั้ง <code>rea-agents</code> เพิ่มเติม:</p>
              ${codeBlock(
                "ติดตั้ง REA CLI (Node.js 20+)",
                `npm install -g rea-agents
enixera-sec-bot --json rea status`
              )}

              <h2>ตั้งค่าไฟล์ .env</h2>
              <p>คัดลอก <code>.env.example</code> เป็น <code>.env</code> เมื่อต้องการต่อฐานข้อมูลภายนอกหรือ Webhook:</p>
              ${codeBlock(
                ".env",
                `ENIXERA_DB_BACKEND=sqlite
ENIXERA_STATE_DB=./data/enixera_state.db

# ตัวเลือก PostgreSQL / Supabase
# ENIXERA_DB_BACKEND=postgres
# DATABASE_URL=postgresql://user:pass@host:5432/enixera_sec?sslmode=require

# ตัวเลือกแจ้งเตือน Slack / Discord / Telegram Webhook
# ENIXERA_ALERT_WEBHOOK_URL=https://hooks.example.com/secbot`
              )}
            `,
          },
          {
            route: "/learn/0.3/quickstart",
            title: "เริ่มต้นด่วน 5 นาที",
            summary: "สแกนเครื่องแบบ Read-Only ดูคะแนนความเสี่ยง MITRE และเปิดหน้า SOC Console ใน 4 คำสั่ง",
            html: `
              <h1>เริ่มต้นด่วน (Quickstart)</h1>
              <p class="lead">เริ่มตั้งแต่โคลนโค้ดจนเปิดหน้า SOC Console และดูรายงานความเสี่ยงแรกของคุณได้ใน 4 คำสั่ง</p>

              <h2>1. ตรวจสอบ Backend ฐานข้อมูล</h2>
              <p>ค่าเริ่มต้นจะสร้างฐานข้อมูล SQLite WAL ให้อัตโนมัติเมื่อรันครั้งแรก:</p>
              ${codeBlock("Terminal", `enixera-sec-bot --json db status`)}

              <h2>2. สแกน Host แบบ Read-Only</h2>
              <p>ตรวจพอร์ตที่เปิดรับ, การ Bind <code>0.0.0.0</code> ที่เสี่ยง และไฟล์คอนฟิกโดยไม่แก้ระบบ:</p>
              ${codeBlock("Terminal", `enixera-sec-bot --json audit host --profile linux-server --save-db`)}

              <h2>3. เพิ่มเซิร์ฟเวอร์เข้า Vault แบบเข้ารหัส</h2>
              <p>บันทึกข้อมูลเซิร์ฟเวอร์แบบ Postman Environment พร้อมตัวแปรใช้งาน:</p>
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

              <h2>4. เปิด Real-Time SOC Console</h2>
              <p>รันเว็บคอนโซลบนพอร์ต <code>127.0.0.1:4788</code>:</p>
              ${codeBlock("Terminal", `enixera-sec-bot dashboard --host 127.0.0.1 --port 4788`)}

              ${callout(
                "tip",
                "ขั้นถัดไป",
                "<p>พร้อมจัดดัชนีกฎตรวจจับ 12,000+ ข้อแล้วหรือยัง? ไปต่อที่ <a href='#/learn/0.3/tutorial/mitre-rules'>บทที่ 1: กฎ MITRE ATT&amp;CK</a></p>"
              )}
            `,
          },
        ],
      },
      {
        key: "tutorial",
        title: "บทเรียนทีละขั้น",
        items: [
          {
            route: "/learn/0.3/tutorial/mitre-rules",
            title: "1. กฎ MITRE ATT&CK",
            summary: "นำเข้ากฎ Sigma, Elastic, Splunk, Panther ลง SQLite FTS5 และวิเคราะห์จุดบอด",
            html: `
              <h1>1. คลังกฎ MITRE ATT&amp;CK</h1>
              <p class="lead">สร้างดัชนีค้นหาแบบ Offline ความเร็วสูงบน SQLite FTS5 จากกฎตรวจจับ Open-Source กว่า 12,000+ รายการ</p>

              <h2>แหล่งกฎที่รองรับ</h2>
              <table>
                <thead><tr><th>แหล่งที่มา</th><th>จุดเด่น</th><th>รูปแบบไฟล์</th></tr></thead>
                <tbody>
                  <tr><td><strong>Sigma</strong></td><td>กฎมาตรฐานข้าม SIEM สำหรับ Linux/Windows/Cloud</td><td>YAML</td></tr>
                  <tr><td><strong>Elastic Security</strong></td><td>Endpoint, Auditd, Sysmon, Kubernetes และ Cloud</td><td>TOML</td></tr>
                  <tr><td><strong>Splunk Security Content</strong></td><td>การตรวจจับระดับ Enterprise, Identity และ Lateral Movement</td><td>YAML / SPL</td></tr>
                  <tr><td><strong>Anvilogic / Panther / Sublime</strong></td><td>Cloud, Python Detections และภัยคุกคาม Email/Identity</td><td>YAML / Python</td></tr>
                </tbody>
              </table>

              <h2>นำเข้าไฟล์ Workbook</h2>
              ${codeBlock(
                "Ingest เข้า SQLite FTS5",
                `enixera-sec-bot --json rules ingest --xlsx ./data/mitre_rules.xlsx
enixera-sec-bot --json rules stats`
              )}

              <h2>ค้นหาและวิเคราะห์จุดบอด (Coverage Matrix)</h2>
              ${codeBlock(
                "ค้นหากฎ & เช็กจุดบอดตาม Profile",
                `enixera-sec-bot --json rules search -q "ssh brute force" --profile linux-server --min-severity high
enixera-sec-bot --json rules show 1042 --fetch-source
enixera-sec-bot --json rules coverage --profile container-k8s`
              )}
            `,
          },
          {
            route: "/learn/0.3/tutorial/host-and-logs",
            title: "2. ตรวจ Host และล่า Log",
            summary: "สแกนเครื่องแบบ Read-Only ล่า Log ด้วย 52 ลายเซ็น MITRE & CVE และคู่มือรับมือ RSA Auth Manager CVE-2026-103052, Samba CVE-2026-125632, Apple BoringSSL, Windows SMB, Exchange OWA & CISA KEV ธ.ค. 2569",
            html: `
              <h1>2. ตรวจ Host และล่าภัยคุกคามใน Log</h1>
              <p class="lead">ตรวจสอบความเสี่ยงเครื่องจริงหรือวิเคราะห์ไฟล์ Snapshot แบบ Offline พร้อมสแกน Log ด้วย 52 ลายเซ็น MITRE ATT&amp;CK &amp; CVE ล่าสุด (ครอบคลุม RSA Auth Manager, Samba, Apple BoringSSL, Windows SMB 3.1.1, Exchange OWA, PaperCut, Trellix HX, Linux NFS, MongoDB Ops Manager, Node.js 26 และ Java/PHP)</p>

              <h2>ตรวจ Posture เครื่องแบบ Read-Only</h2>
              <p>ตรวจจับพอร์ตที่เปิดรับบน <code>0.0.0.0</code>, Firewall, ไฟล์ Config (SSH/Nginx/Docker), ไฟล์ <code>package.json</code> (<strong>React2Shell CVE-2025-55182</strong>) และสถานะ <strong>Windows IIS / .NET (NemesIIS CVE-2026-142748 &amp; IIS2Bleed CVE-2026-145705)</strong> โดยไม่แก้ค่าระบบ</p>
              ${codeBlock(
                "สแกน Host + โฟลเดอร์ Config",
                `enixera-sec-bot --json audit host \\
  --profile linux-server \\
  --config-dir /etc/ssh \\
  --save-db`
              )}

              <h2>ล่า Log ด้วย 52 ลายเซ็น MITRE &amp; CVE</h2>
              <p>ตรวจจับ SSH Brute Force, Reverse Shell, Encoded PowerShell, SQLi, Webshell, Crypto Miner และช่องโหว่เซิร์ฟเวอร์ล่าสุดปี 2026:</p>
              <ul>
                <li><strong>Windows IIS / ASP.NET:</strong> <strong>NemesIIS (<code>CVE-2026-142748</code>)</strong> และ <strong>IIS2Bleed (<code>CVE-2026-145705</code>)</strong> — <code>w3wp.exe</code> แตก compiler/shell, URL linebreak breakout, และการยิง <code>WEB~1.CONFIG</code> / Range anomaly</li>
                <li><strong>NGINX2Root (<code>CVE-2026-123007</code> / <code>CVE-2026-123633</code> / <code>CVE-2026-123634</code>):</strong> เช็กเวอร์ชัน NGINX เสี่ยง <code>&lt; 1.30.7</code> / <code>&lt; 1.31.9</code> เมื่อเปิด HTTP/2 และจับสัญญาณ worker crash / overflow</li>
                <li><strong>React / Next.js &amp; Tomcat:</strong> <strong>React2Shell (<code>CVE-2025-55182</code>)</strong> — ตรวจ Node/Next.js แตก shell + เช็ก <code>package.json</code> และจับ Tomcat <code>PUT</code> .jsp</li>
                <li><strong>Redis, PostgreSQL, Kubernetes &amp; OpenSSH:</strong> ตรวจ Redis (<code>CVE-2026-25243</code>, <code>CVE-2025-49844</code>), PostgreSQL (<code>CVE-2026-6460</code>, <code>CVE-2026-2005</code> pgcrypto), Kubernetes Control Plane (<code>CVE-2026-124275</code>, <code>CVE-2026-126533</code>) และ OpenSSH <strong>regreSSHion (<code>CVE-2024-6387</code>)</strong></li>
                <li><strong>CISA KEV &amp; Enterprise (21–22 ธ.ค. 2569):</strong> OpenPanel (<code>CVE-2026-156530</code> &lt; 3.38.0), Oracle24Shell (<code>CVE-2026-127507</code>), Fortinet FortiWeb (<code>CVE-2026-142383</code>), Cisco ASA/FTD (<code>CVE-2026-131524</code>), Mitel MiCollab (<code>CVE-2026-155120</code>/<code>155121</code>), SAP NetWeaver (<code>CVE-2026-120017</code>), VMware vCenter (<code>CVE-2026-123903</code>) และ ONLYOFFICE (<code>CVE-2026-142119</code>)</li>
              </ul>
              ${codeBlock(
                "สแกนหลายไฟล์พร้อมกัน",
                `enixera-sec-bot --json hunt /var/log/auth.log /var/log/nginx/access.log --max-lines 50000`
              )}

              <h2>แจ้งเตือนและวิธีรับมือ NemesIIS Autohunt (ThaiCERT 15 ธ.ค. 2569)</h2>
              <p>อัปเดต <strong>v0.5.1</strong> เพิ่มการตรวจจับมัลแวร์ Worm <strong>NemesIIS Autohunt</strong> (<code>CVE-2026-142748</code> CVSS 9.8 + <code>CVE-2026-105519</code>) ที่แพร่กระจายอัตโนมัติบนเซิร์ฟเวอร์ IIS / Classic ASP.NET และมีประเทศไทยอยู่ในกลุ่มเป้าหมาย:</p>
              <ul>
                <li><strong>ลายเซ็น IoC ใน Log (<code>SG-IIS-NEMESIIS-AUTOHUNT-IOC</code>):</strong> User-Agent <code>autohunt/1.0</code>, โดเมน <code>x.trustx[.]cc</code> / <code>iispost.php</code>, Scheduled Tasks <code>WinDefUpd</code> / <code>WinDefUpdBoot</code>, บัญชีแฝง <code>nmsadm</code> และชื่อไฟล์ต้องสงสัย (<code>iis.exe</code>, <code>iisadmin.exe.exe</code>, <code>iisadmin.exe</code>, <code>dll.exe</code> — ควรตรวจพาธ ลายเซ็นดิจิทัล และ Hash ก่อนลบ)</li>
                <li><strong>ตรวจ <code>web.config</code> ชั่วคราว:</strong> แจ้งเตือนหากเปิด <code>urlLinePragmas="true"</code> หรือ <code>Switch.System.IO.UseLegacyPathHandling=true</code></li>
                <li><strong>Collector Windows:</strong> <code>collectors/collect_windows.ps1</code> เก็บรายชื่อ <code>local_admins</code> และ <code>defender_exclusions</code> แบบ Read-Only เพิ่มแล้ว</li>
              </ul>
              <table>
                <thead><tr><th>Windows Server</th><th>.NET Framework</th><th>แพตช์วันที่ 8 ธ.ค. 2569 (KB)</th></tr></thead>
                <tbody>
                  <tr><td>Windows Server 2025</td><td>3.5 &amp; 4.8.1</td><td><code>KB5137282</code></td></tr>
                  <tr><td>Windows Server 2022</td><td>3.5 &amp; 4.8.1 / 4.8</td><td><code>KB5137284</code> / <code>KB5137287</code></td></tr>
                  <tr><td>Windows Server 2019</td><td>3.5 &amp; 4.8 / 4.7.2</td><td><code>KB5137289</code> / <code>KB5137290</code></td></tr>
                  <tr><td>Windows Server 2016</td><td>4.8 / 3.5–4.7.2</td><td><code>KB5137295</code> / <code>KB5134786</code></td></tr>
                </tbody>
              </table>
              ${callout(
                "warning",
                "ต้องลงแพตช์ + Reboot ทั้งเครื่อง",
                "<p>ติดตั้งทั้งแพตช์ .NET (8 ธ.ค. 2569) และ Windows OOB IIS <code>CVE-2026-105519</code> (10 ธ.ค. 2569) จากนั้น <strong>Restart เซิร์ฟเวอร์ทั้งเครื่อง</strong> (การ Recycle App Pool ไม่เพียงพอ) และเปลี่ยน ASP.NET <code>machineKey</code> ใหม่ครับ</p>"
              )}

              <h2>ตรวจ Windows IIS &amp; NemesIIS (CVE-2026-142748)</h2>
              <ul>
                <li>ตรวจบริการ IIS (<code>W3SVC</code>) คู่กับ Classic ASP.NET (.NET Framework 3.5 / 4.6.2–4.8.1) ที่ยังไม่พบแพตช์เดือน Dec 2026+</li>
                <li>เตือนหากเครื่องยังมีสถานะ <strong>Pending Reboot</strong> หลังอัปเดต (การรีไซเคิล App Pool อย่างเดียวไม่พอสำหรับ CVE-2026-142748)</li>
                <li>ตรวจหา Process ลูกต้องสงสัยใต้ <code>w3wp.exe</code> เช่น <code>csc.exe</code>, <code>vbc.exe</code>, <code>cmd.exe</code>, <code>powershell.exe</code>, <code>whoami.exe</code></li>
              </ul>

              <h2>เก็บ Snapshot จากเซิร์ฟเวอร์ที่ไม่มี Python/SSH</h2>
              ${tabGroup([
                {
                  label: "Linux Target",
                  file: "collectors/collect_linux.sh",
                  code: `bash collectors/collect_linux.sh > edge-node-01.json
enixera-sec-bot --json audit snapshot edge-node-01.json --profile linux-server`,
                },
                {
                  label: "Windows Target",
                  file: "collectors/collect_windows.ps1",
                  code: `pwsh -File collectors/collect_windows.ps1 -OutFile win-app-01.json
enixera-sec-bot --json audit snapshot win-app-01.json --profile windows-server`,
                },
              ])}
            `,
          },
          {
            route: "/learn/0.3/tutorial/postman-env-vault",
            title: "3. Postman SSH Env Vault",
            summary: "จัดการข้อมูล Server/SSH/Password/Env แบบ Postman เข้ารหัส Fernet AES-128 และ Import/Export JSON",
            html: `
              <h1>3. จัดการ Server &amp; SSH Vault สไตล์ Postman</h1>
              <p class="lead">จัดกลุ่มเซิร์ฟเวอร์ Staging / Production เหมือน Postman Environment พร้อมการเข้ารหัส Fernet AES-128 และสลับ Environment ได้ทันที</p>

              ${callout(
                "security",
                "แยกเก็บความลับปลอดภัยในเครื่อง",
                "<p>รหัสผ่าน SSH และตัวแปร <code>secret</code> ถูกเข้ารหัสด้วย <code>cryptography.fernet</code> (AES-128-CBC + HMAC-SHA256) ใน <code>.enixera_vault/</code> และจะไม่ถูกส่งออกไปฐานข้อมูลภายนอกหรือไฟล์ Export ที่ปิดความลับ</p>"
              )}

              <h2>สร้างและทดสอบ Environment</h2>
              ${codeBlock(
                "CLI Vault Workflow",
                `enixera-sec-bot --json env set \\
  --name Prod-Edge-01 \\
  --host 198.51.100.20 \\
  --port 22 \\
  --user secops \\
  --auth-type key \\
  --key-path ~/.ssh/secops_ed25519 \\
  --profile linux-server \\
  --var NGINX_CONF=/etc/nginx/nginx.conf \\
  --secret-var API_HEALTH_TOKEN=tok_example_secret

enixera-sec-bot --json env test env-prod-edge-01
enixera-sec-bot --json env audit-ssh env-prod-edge-01`
              )}

              <h2>นำเข้า/ส่งออก Postman Environment JSON</h2>
              ${codeBlock(
                "Postman v2.1",
                `enixera-sec-bot env export-postman env-prod-edge-01 --out ./prod-edge.postman_environment.json
enixera-sec-bot --json env import-postman ./prod-edge.postman_environment.json`
              )}
            `,
          },
          {
            route: "/learn/0.3/tutorial/rea-triage",
            title: "4. วิเคราะห์ไฟล์ด้วย REA",
            summary: "ตรวจ Binary, JS/Electron และ .NET Assembly แบบ Static ก่อนอนุญาตให้รันบน Server",
            html: `
              <h1>4. วิเคราะห์ไฟล์ต้องสงสัยด้วย REA (Static Triage)</h1>
              <p class="lead">สแกนไฟล์ Binary, JavaScript/Electron และ .NET Assembly แบบ Static โดยไม่สั่งรันโค้ดอันตราย</p>

              ${codeBlock(
                "คำสั่ง REA Triage",
                `enixera-sec-bot --json rea status
enixera-sec-bot --json rea triage ./suspect_bundle.js --mode auto

# รวม Host Audit + Log Hunt + REA Triage ในคำสั่งเดียว
enixera-sec-bot --json investigate \\
  --profile linux-server \\
  --log /var/log/auth.log \\
  --artifact ./suspect_worker.bin \\
  --save-prefix ./reports/incident_01`
              )}

              ${callout(
                "warning",
                "Static Analysis เท่านั้น",
                "<p><code>rea triage</code> จะไม่อนุญาตให้รันไฟล์ต้องสงสัยจริง หากต้องทดสอบพฤติกรรม Dynamic ควรใช้ Sandbox ที่ตัดขาดจากเครือข่าย</p>"
              )}
            `,
          },
          {
            route: "/learn/0.3/tutorial/realtime-soc",
            title: "5. Real-Time SOC Console",
            summary: "ติดตามกราฟ CPU/RAM สดทุก 2 วินาที, Alert จาก Log Watcher และจัดการ Env Vault บนเว็บ",
            html: `
              <h1>5. Real-Time SOC Console</h1>
              <p class="lead">ดูกราฟ Telemetry สดทุก 2 วินาทีและแจ้งเตือน Real-Time ผ่าน Server-Sent Events (SSE) บนหน้าเว็บโทน Dark-Luxury</p>

              <h2>วิดีโอคู่มือการใช้งานทุกเมนู (ภาษาไทย และ ภาษาอังกฤษ)</h2>
              <div class="video-demo-card">
                <div class="video-demo-header">
                  <span><strong>วิดีโอสาธิต Console (v0.4.0)</strong> · รีวิวครบทุกเมนู 48 วินาที</span>
                  <span><a href="./assets/secguard_console_walkthrough_th_v2.mp4" download>ดาวน์โหลด MP4 ไทย</a> · <a href="./assets/secguard_console_walkthrough_en_v2.mp4" target="_blank" rel="noopener">สลับดูเวอร์ชันภาษาอังกฤษ (EN)</a></span>
                </div>
                <video class="video-demo-player" controls preload="metadata" playsinline>
                  <source src="./assets/secguard_console_walkthrough_th_v2.mp4" type="video/mp4" />
                </video>
              </div>
              <table>
                <thead><tr><th>ช่วงเวลา</th><th>เมนู / ฟีเจอร์ที่แสดงในวิดีโอ</th></tr></thead>
                <tbody>
                  <tr><td><code>00:00</code></td><td>Real-Time Dashboard — กราฟ CPU/RAM สดทุก 2 วินาที คะแนนความเสี่ยง และสัดส่วนกฎ MITRE 12,007 รายการ</td></tr>
                  <tr><td><code>00:06</code></td><td>Servers &amp; Env Vault — จัดการ SSH แบบเข้ารหัส Fernet ตัวแปร <code>{{VAR}}</code> และนำเข้า Postman JSON</td></tr>
                  <tr><td><code>00:12</code></td><td>MITRE 12,007 Rules — ค้นหากฎด้วย SQLite FTS5 ความเร็วสูง และเปิดดู YAML/TOML ต้นฉบับ</td></tr>
                  <tr><td><code>00:18</code></td><td>Real-Time Log Watcher — แจ้งเตือน Alert สดผ่าน SSE พร้อมปุ่มจำลองเหตุการณ์ทดสอบ</td></tr>
                  <tr><td><code>00:22</code></td><td>Host &amp; Snapshot Audit — จับเวลาสแกนสด + ตรวจวิเคราะห์ Snapshot ช่องโหว่ NemesIIS (<code>CVE-2026-142748</code>) และ Multi-CVE</td></tr>
                  <tr><td><code>00:29</code></td><td>REA Artifact Triage — วิเคราะห์ไฟล์ Binary/Script แบบ Static พร้อม SHA-256 ค่า Entropy และเวลาประมวลผล</td></tr>
                  <tr><td><code>00:41</code></td><td>Scheduled Scans &amp; DB Sync — โหลดประวัติสแกนย้อนหลังอัตโนมัติทันทีที่เปิดแท็บ พร้อมซิงก์ฐานข้อมูลในคลิกเดียว</td></tr>
                </tbody>
              </table>

              <h2>เปิดใช้งานพร้อมเฝ้า Log สด</h2>
              ${codeBlock(
                "Start Console",
                `enixera-sec-bot dashboard \\
  --host 127.0.0.1 \\
  --port 4788 \\
  --watch-log /var/log/auth.log \\
  --watch-log /var/log/nginx/access.log`
              )}

              <h2>แท็บหลักใน Console</h2>
              <ul>
                <li><strong>Overview</strong> — กราฟ CPU/RAM Sparkline สดทุก 2 วินาที, ปุ่มสแกน Read-Only / Scheduled Delta Scan และตารางแจ้งเตือนจาก Log Watcher</li>
                <li><strong>Server &amp; SSH Vault</strong> — หน้าแก้ไข Server/SSH/Password/Env แบบ Postman พร้อมปุ่ม Test SSH และ Export Postman JSON</li>
                <li><strong>MITRE Rules</strong> — ช่องค้นหากฎ FTS5 ทันที</li>
                <li><strong>BYODB Storage</strong> — ตรวจสถานะการเชื่อมต่อฐานข้อมูลของคุณและปุ่ม Sync Metadata เซิร์ฟเวอร์</li>
              </ul>
            `,
          },
          {
            route: "/learn/0.3/tutorial/byodb",
            title: "6. ต่อฐานข้อมูลของคุณ (BYODB)",
            badge: "BYODB",
            summary: "เชื่อมต่อ SQLite, PostgreSQL, Supabase, HTTP/NoSQL API หรือ Webhook ของคุณเอง",
            html: `
              <h1>6. เชื่อมต่อฐานข้อมูลของคุณเอง (BYODB)</h1>
              <p class="lead">Enixera-Sec-Bot ออกแบบให้เป็น Standalone 100% ใช้ SQLite ได้ทันที หรือตั้งค่า <code>ENIXERA_DB_BACKEND</code> เพื่อต่อ PostgreSQL, Supabase, HTTP/NoSQL หรือ Webhook ของคุณเอง</p>

              <h2>ขอบเขตข้อมูลและความปลอดภัย</h2>
              ${BYODB_SVG}

              <h2>เลือก Backend ที่ต้องการใช้งาน</h2>
              ${tabGroup([
                {
                  label: "SQLite (ค่าเริ่มต้น)",
                  file: ".env",
                  code: `ENIXERA_DB_BACKEND=sqlite
ENIXERA_STATE_DB=./data/enixera_state.db

enixera-sec-bot --json db status`,
                },
                {
                  label: "PostgreSQL / Supabase",
                  file: "Terminal + .env",
                  code: `# 1. ติดตั้ง PostgreSQL driver
pip install -e ".[postgres]"

# 2. รันไฟล์ SQL Migration 1 ครั้ง
psql "$DATABASE_URL" -f migrations/001_init_postgres.sql

# 3. ตั้งค่าใน .env
ENIXERA_DB_BACKEND=postgres
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@db.example.com:5432/enixera_sec?sslmode=require

# 4. ตรวจสอบและ Sync
enixera-sec-bot --json db status
enixera-sec-bot --json db sync-servers`,
                },
                {
                  label: "HTTP / NoSQL REST",
                  file: ".env",
                  code: `ENIXERA_DB_BACKEND=http-nosql
ENIXERA_DB_HTTP_URL=https://api.yourdomain.com/secbot-db
ENIXERA_DB_HTTP_TOKEN=your_bearer_token_here

# Endpoint ที่รองรับบน API ของคุณ:
#   GET /health
#   PUT /col/{collection}/{id}  body: {"doc": {...}}

enixera-sec-bot --json db status`,
                },
                {
                  label: "Webhook Relay",
                  file: ".env",
                  code: `# ใช้ร่วมกับ DB ใดก็ได้เพื่อยิงแจ้งเตือน High/Critical
ENIXERA_ALERT_WEBHOOK_URL=https://hooks.yourdomain.com/enixera-alerts
ENIXERA_ALERT_WEBHOOK_SECRET=optional_shared_header_secret

enixera-sec-bot --json db test-webhook
enixera-sec-bot --json schedule-run --webhook`,
                },
              ])}
            `,
          },
          {
            route: "/learn/0.3/tutorial/deploy",
            title: "7. การ Deploy ขึ้น Production",
            badge: "Guide",
            summary: "รันบน Production ด้วย systemd, Docker Compose, Reverse Proxy TLS, Cron และขึ้น GitHub Pages",
            html: `
              <h1>7. การ Deploy ขึ้น Production</h1>
              <p class="lead">แนวทางนำ Enixera-Sec-Bot ขึ้นใช้งานจริงบนเซิร์ฟเวอร์อย่างปลอดภัย พร้อมวิธี Publish เว็บเอกสารนี้ขึ้น GitHub Pages (<code>github.io</code>)</p>

              ${callout(
                "warning",
                "ห้ามเปิดพอร์ต 4788 ออกอินเทอร์เน็ตโดยตรง",
                "<p>ให้ Bind SOC Console ไว้ที่ <code>127.0.0.1:4788</code> เสมอ และวางไว้หลัง Reverse Proxy ที่เปิด TLS + Authentication (Caddy, Nginx, Cloudflare Access หรือเข้าผ่าน WireGuard/Tailscale)</p>"
              )}

              <h2>ตัวอย่าง Config สำหรับ Production</h2>
              ${tabGroup([
                {
                  label: "systemd (Linux)",
                  file: "/etc/systemd/system/enixera-sec-bot.service",
                  code: `[Unit]
Description=Enixera-Sec-Bot Real-Time SOC Console
After=network-online.target

[Service]
Type=simple
User=secops
WorkingDirectory=/opt/Enixera-Sec-Bot
EnvironmentFile=/opt/Enixera-Sec-Bot/.env
ExecStart=/opt/Enixera-Sec-Bot/.venv/bin/enixera-sec-bot dashboard --host 127.0.0.1 --port 4788 --watch-log /var/log/auth.log
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target`,
                },
                {
                  label: "Docker Compose",
                  file: "docker-compose.yml",
                  code: `services:
  enixera-sec-bot:
    build: .
    restart: unless-stopped
    ports:
      - "127.0.0.1:4788:4788"
    env_file:
      - .env
    volumes:
      - ./data:/app/data
      - ./.enixera_vault:/app/.enixera_vault
      - ./reports:/app/reports
      - /var/log:/host_logs:ro`,
                },
                {
                  label: "Caddy TLS Proxy",
                  file: "Caddyfile",
                  code: `soc.yourdomain.com {
    basic_auth {
        secops $2a$14$REPLACE_WITH_BCRYPT_HASH
    }
    reverse_proxy 127.0.0.1:4788 {
        flush_interval -1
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
        proxy_buffering off;
    }
}`,
                },
              ])}

              <h2>ตั้งสแกนอัตโนมัติรายวัน</h2>
              ${tabGroup([
                {
                  label: "Linux Cron",
                  file: "crontab -e",
                  code: `30 8 * * * cd /opt/Enixera-Sec-Bot && /opt/Enixera-Sec-Bot/.venv/bin/enixera-sec-bot --json schedule-run --profile linux-server --webhook >> /var/log/enixera-cron.log 2>&1`,
                },
                {
                  label: "Windows Task Scheduler",
                  file: "PowerShell",
                  code: `$action = New-ScheduledTaskAction -Execute "C:\\opt\\Enixera-Sec-Bot\\.venv\\Scripts\\enixera-sec-bot.exe" -Argument "--json schedule-run --profile windows-server --webhook"
$trigger = New-ScheduledTaskTrigger -Daily -At 08:30AM
Register-ScheduledTask -TaskName "EnixeraSecBotDailyAudit" -Action $action -Trigger $trigger -RunLevel Limited`,
                },
              ])}

              <h2>Publish เว็บเอกสารขึ้น GitHub Pages (github.io)</h2>
              <ol>
                <li>สร้าง repository ชื่อ <code>Enixera-Sec-Bot</code> บน GitHub</li>
                <li>Push branch <code>main</code> ขึ้น GitHub แล้วเปิด <strong>Settings &rarr; Pages &rarr; Source = GitHub Actions</strong></li>
                <li>Workflow <code>.github/workflows/pages.yml</code> จะ deploy โฟลเดอร์ <code>docs/</code> ขึ้น <code>https://&lt;your-org&gt;.github.io/Enixera-Sec-Bot/</code> ให้อัตโนมัติ</li>
              </ol>
            `,
          },
        ],
      },
      {
        key: "reference",
        title: "อ้างอิง (Reference)",
        items: [
          {
            route: "/learn/0.3/reference/cli-mcp",
            title: "คำสั่ง CLI & MCP",
            summary: "ตารางคำสั่ง CLI ทั้งหมดและการตั้งค่า MCP Server 10 เครื่องมือ",
            html: `
              <h1>ตารางอ้างอิง CLI &amp; MCP Server</h1>
              <p class="lead">รวมคำสั่ง CLI ทั้งหมดและการเชื่อมต่อ Stdio JSON-RPC 2.0 MCP Server สำหรับ AI Assistant</p>

              <h2>คำสั่ง CLI หลัก</h2>
              <table>
                <thead><tr><th>คำสั่ง</th><th>หน้าที่</th></tr></thead>
                <tbody>
                  <tr><td><code>enixera-sec-bot rules ingest --xlsx &lt;file&gt;</code></td><td>สร้างฐานข้อมูล SQLite FTS5 จากไฟล์ MITRE Workbook</td></tr>
                  <tr><td><code>enixera-sec-bot rules search -q &lt;text&gt;</code></td><td>ค้นหากฎตรวจจับตามคำค้น, Tactic, Severity, Profile</td></tr>
                  <tr><td><code>enixera-sec-bot audit host [--save-db]</code></td><td>สแกนความปลอดภัยเครื่องแบบ Read-Only</td></tr>
                  <tr><td><code>enixera-sec-bot hunt &lt;log_paths...&gt;</code></td><td>ล่าภัยคุกคามใน Log ด้วย 18 ลายเซ็น MITRE</td></tr>
                  <tr><td><code>enixera-sec-bot env set / list / test / audit-ssh</code></td><td>จัดการ Server &amp; SSH Vault แบบเข้ารหัส</td></tr>
                  <tr><td><code>enixera-sec-bot db status / sync-servers</code></td><td>ตรวจสอบสถานะและ Sync ข้อมูลเข้า BYODB</td></tr>
                  <tr><td><code>enixera-sec-bot dashboard --port 4788</code></td><td>เปิดหน้า Real-Time SOC Console</td></tr>
                </tbody>
              </table>

              <h2>ตั้งค่า MCP Server (10 Tools)</h2>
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
            `,
          },
          {
            route: "/learn/0.3/reference/security-model",
            title: "โมเดลความปลอดภัย",
            summary: "หลักการ Read-Only, การเข้ารหัส Fernet, ความเป็นส่วนตัว และเงื่อนไข License",
            html: `
              <h1>โมเดลความปลอดภัยและความเป็นส่วนตัว</h1>
              <p class="lead">ออกแบบด้วยหลัก Defensive-First เพื่อให้ปลอดภัยต่อการรันบน Production Infrastructure</p>

              <h2>หลักประกัน 5 ข้อ</h2>
              <ol>
                <li><strong>Read-Only โดยโครงสร้าง</strong> — การสแกน Host และ SSH ไม่แก้ไขไฟล์ระบบ Firewall หรือบัญชีผู้ใช้</li>
                <li><strong>Dry-Run Playbooks</strong> — คำสั่งแก้ไขปัญหาถูกสร้างเป็นคู่มือแนะนำให้วิศวกรตรวจสอบก่อนรันเสมอ</li>
                <li><strong>Fernet AES-128 Vault</strong> — รหัสผ่านและ secret variables ถูกเข้ารหัสในเครื่องและถูกตัดออกก่อน sync ไป DB ภายนอก</li>
                <li><strong>Zero Phone-Home</strong> — ไม่มีการส่ง Telemetry หรือข้อมูลใดๆ ออกนอกเครื่องโดยไม่ตั้งค่าเอง</li>
                <li><strong>Versioned Audit Trail</strong> — รายงานการสแกนถูกบันทึกแยกเวอร์ชัน <code>_v1</code>, <code>_v2</code> ไม่เขียนทับประวัติเดิม</li>
              </ol>

              <h2>เงื่อนไขการใช้งาน (License)</h2>
              <ul>
                <li><strong>ใช้ส่วนตัวและภายในทีมเท่านั้น</strong> — อนุญาตให้ใช้งานส่วนตัวหรือภายในทีมของตนเองบนระบบที่ได้รับอนุญาตโดยชอบด้วยกฎหมาย</li>
                <li><strong>ห้ามใช้ในทางที่ผิด</strong> — ห้ามนำไปใช้โจมตี ละเมิด หรือกระทำการใดๆ ที่ผิดกฎหมาย</li>
                <li><strong>ห้ามนำไปขายหรือทำการค้า</strong> — ห้ามนำไปขายต่อ หาผลประโยชน์ หรือให้บริการเชิงพาณิชย์</li>
                <li><strong>Full Version</strong> — หากต้องการใช้งานเวอร์ชันเต็มหรือสิทธิ์เชิงพาณิชย์ กรุณาติดต่อที่ <strong>Enixera Page</strong></li>
              </ul>
            `,
          },
        ],
      },
    ],
  };
})();
