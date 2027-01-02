---
name: enixera-sec-bot
description: Standalone AI Server Security CLI, 10-tool MCP Server, Postman-Style Encrypted SSH Vault, MITRE ATT&CK FTS5 Rules Engine, REA Static Artifact Triage, and Bring-Your-Own-DB (BYODB) SOC Console. Use whenever auditing server posture (read-only), hunting logs for MITRE ATT&CK indicators, triaging suspicious binaries/JS/Electron/.NET artifacts, managing encrypted SSH environments, connecting SQLite/PostgreSQL/HTTP-NoSQL/Webhook backends, or maintaining Enixera-Sec-Bot & its EN/TH GitHub Pages docs. Thai triggers: สแกนเซิร์ฟเวอร์ด้วย Enixera-Sec-Bot, ตรวจความปลอดภัยเซิร์ฟเวอร์แบบ standalone, ตั้งค่า BYODB Enixera-Sec-Bot, อัปเดตสกิล Enixera-Sec-Bot.
---

# Enixera-Sec-Bot Skill

Use `enixera-sec-bot` to run **100% standalone, read-only** server security audits (including NemesIIS `CVE-2026-142748` + Autohunt IoCs, IIS2Bleed, NGINX2Root, Redis, PostgreSQL, Kubernetes, OpenPanel `CVE-2026-156530`, Oracle24Shell `CVE-2026-127507`, FortiWeb `CVE-2026-142383`, Cisco ASA `CVE-2026-131524`, Mitel, SAP, vCenter, ONLYOFFICE, Java4Shell `CVE-2026-114938` / Struts / Spring / Tomcat, PHP Dec 2026 15-CVE batch & PHP2Shell, Node.js 26 `CVE-2026-143945`, ServiceNow AI `CVE-2026-138442`, Movable Type/CatDV KEV, MongoDB Ops Manager `CVE-2026-155101`, Windows SMB 3.1.1 `CVE-2026-126983`, Exchange OWA `CVE-2026-145693`, PaperCut NG/MF, Trellix HX, Linux NFS `CVE-2026-99362`, Barracuda ESG, Apple BoringSSL `CVE-2026-114015`, RSA Auth Manager `CVE-2026-103052`, Samba `CVE-2026-125632`, Proxmox VE `CVE-2026-157312`, ActiveMQ `CVE-2026-149118`, Rocket RTE `CVE-2026-155261`, Anacron `CVE-2026-159651`, PyPI/npm supply-chain, Claude Desktop "Umber Finch" (`umber-finch.bin`), SonicWall SMA 1000 `CVE-2026-152654`, ByteDance UI-TARS `CVE-2026-81735`, Rapid7 Velociraptor `CVE-2026-156984`, Apache Axis `CVE-2026-90436`, CAREL boss `CVE-2026-149358`, Nu HTML Checker `CVE-2026-161211`, Linux glibc `CVE-2026-136270`, Linux Netfilter BunkerBuster `CVE-2026-157642`, Ubiquiti UniFi OS `CVE-2026-162355`, Apache Syncope `CVE-2026-149407`, GLPI KEV, macOS RPG Stealer, VMware vCenter `CVE-2026-149566` (CISA KEV), Kroki Server `CVE-2026-162920`, Cinc Server `CVE-2026-160458`, COPA-DATA zenon `CVE-2026-162487`, HaloPSA Halo2Shell `CVE-2026-160777` (CISA KEV), CyberPanel `CVE-2027-21410`, Trellix HX `CVE-2026-13403`/`107101`/`107105`, PaperCut `CVE-2026-94182`, Apple WebKit d0wnp0ur `CVE-2026-132519`, Foxit/MSPbots Entra ID cross-tenant abuse, React2Shell, and OpenSSH checks), hunt logs against 75 MITRE ATT&CK & CVE signatures, search 12,000+ MITRE ATT&CK detection rules in SQLite FTS5, triage suspicious artifacts via `morluto/rea`, manage encrypted Postman-style SSH environments, and persist results to your own database (`sqlite`, `postgres`, `http-nosql`, or `webhook`).

## Safety & Privacy Invariants
1. **Strictly Read-Only by Construction**: Host audits, remote collectors (`collectors/collect_linux.sh`, `collectors/collect_windows.ps1`), and SSH audits never modify firewall rules, users, services, or system configs. All remediation steps are emitted as dry-run advisory playbooks.
2. **Encrypted Secrets at Rest (Fernet AES-128)**: SSH passwords and `secret` environment variables are encrypted locally in `.enixera_vault/` (`0600` key) and are **NEVER** written to external BYODB adapters or redacted Postman exports.
3. **Versioned Deliverables**: Scheduled scans automatically increment `_v1`, `_v2`, etc. without overwriting historical reports.
4. **Public Distribution Cleanliness**: When editing files inside `Enixera-Sec-Bot` or its `docs/`, never commit personal identifiers, private tokens, or internal service URLs.

5. **Untrusted Output Sanitization (Prompt-Injection Boundary):** All MCP tool outputs pass through `output_sanitizer.wrap_mcp_output()` (strips ANSI/invisible/bidi Unicode, neutralizes spoofed role tags, flags injection heuristics, and attaches `_security_boundary.trust = "untrusted-data-only"`).

## Quick CLI Playbook

```bash
# 1. Rules Catalog (SQLite FTS5)
enixera-sec-bot --json rules ingest --xlsx ./data/mitre_rules.xlsx
enixera-sec-bot --json rules search -q "ssh brute force" --profile linux-server --min-severity high
enixera-sec-bot --json rules show 1042 --fetch-source
enixera-sec-bot --json rules coverage --profile linux-server

# 2. Read-Only Host & Snapshot Audits
enixera-sec-bot --json audit host --profile linux-server --save-db
enixera-sec-bot --json audit remote-script --os linux
enixera-sec-bot --json audit snapshot ./edge-node-01.json --profile linux-server

# 3. Log Threat Hunting (18 MITRE Signatures) & REA Artifact Triage
enixera-sec-bot --json hunt /var/log/auth.log /var/log/nginx/access.log --max-lines 50000
enixera-sec-bot --json rea status
enixera-sec-bot --json rea triage ./suspect_bundle.js --mode auto

# 4. Full Defensive Investigation (Host + Logs + REA + Dry-Run Playbook)
enixera-sec-bot --json investigate --profile linux-server --log /var/log/auth.log --save-prefix ./reports/incident_01

# 5. Postman-Style Encrypted Server & SSH Vault
enixera-sec-bot --json env set --name Prod-API --host 10.0.0.25 --port 22 --user ubuntu --auth-type key --profile linux-server --var LOG_DIR=/var/log/nginx --activate
enixera-sec-bot --json env list
enixera-sec-bot --json env test <env_id>
enixera-sec-bot --json env audit-ssh <env_id>
enixera-sec-bot env export-postman <env_id> --out ./prod-api.postman_environment.json
enixera-sec-bot --json env import-postman ./prod-api.postman_environment.json

# 6. Bring-Your-Own-DB (BYODB), Scheduled Delta Scans & Live SOC Console
enixera-sec-bot --json db status
enixera-sec-bot --json db sync-servers
enixera-sec-bot --json db test-webhook
enixera-sec-bot --json schedule-run --profile linux-server --webhook
enixera-sec-bot dashboard --host 127.0.0.1 --port 4788 --watch-log /var/log/auth.log
```

## Bring-Your-Own-DB (BYODB) Configuration

Configure via `.env` or environment variables:

| Backend | `ENIXERA_DB_BACKEND` | Required Configuration |
| :--- | :--- | :--- |
| **SQLite WAL (Default)** | `sqlite` | `ENIXERA_STATE_DB=./data/enixera_state.db` |
| **PostgreSQL / Supabase** | `postgres` | `pip install -e ".[postgres]"`, apply `migrations/001_init_postgres.sql`, set `DATABASE_URL` |
| **HTTP / NoSQL REST** | `http-nosql` | `ENIXERA_DB_HTTP_URL` (+ optional `ENIXERA_DB_HTTP_TOKEN`) |
| **Alert Webhook Relay** | *(any backend)* | `ENIXERA_ALERT_WEBHOOK_URL` (+ optional `ENIXERA_ALERT_WEBHOOK_SECRET`) |

## MCP Server (10 Stdio JSON-RPC 2.0 Tools)

Register `enixera-sec-bot-mcp` in `mcp_config.json`:
- `secbot_catalog_stats`, `secbot_search_rules`, `secbot_mitre_coverage`
- `secbot_audit_host`, `secbot_analyze_snapshot`, `secbot_scan_logs`
- `secbot_rea_triage`, `secbot_env_list`, `secbot_ssh_test`, `secbot_db_status`

## Documentation & Testing Workflow
- **Tests:** Run `python -m pytest tests/test_standalone.py -v` before committing changes.
- **Bilingual Docs (`docs/`):** Keep English (`docs/assets/docs-content.js`) and Thai (`docs/assets/docs-content-th.js`) chapters synchronized; GitHub Pages serves `main /docs` with `docs/.nojekyll`.
