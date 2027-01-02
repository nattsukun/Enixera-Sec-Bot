# Enixera-Sec-Bot

> **Standalone Defensive AI Server Security Agent** — 12,000+ MITRE ATT&CK Detection Rules · Postman-Style Encrypted SSH Env Vault · Real-Time SOC Console · REA Artifact Triage · Bring Your Own DB (BYODB)

[![License: Non-Commercial](https://img.shields.io/badge/License-Non--Commercial-amber.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/)
[![Docs: GitHub Pages](https://img.shields.io/badge/Docs-GitHub%20Pages-emerald.svg)](./docs/index.html)

**Enixera-Sec-Bot** is a standalone, read-only-by-default AI server security CLI, Real-Time SOC Operations Console, and Stdio MCP Server built for engineers and AI agents. Connect your **own database** (SQLite out of the box, PostgreSQL/Supabase, REST/NoSQL HTTP API, or Alert Webhooks) with zero vendor lock-in.

## Highlights

- **100% Standalone & Bring Your Own DB (BYODB):** Works immediately with local SQLite (`ENIXERA_DB_BACKEND=sqlite`), or connect PostgreSQL/Supabase (`migrations/001_init_postgres.sql`), any HTTP/NoSQL REST store (`ENIXERA_DB_HTTP_URL`), or Slack/Discord/Telegram alert webhooks (`ENIXERA_ALERT_WEBHOOK_URL`).
- **MITRE ATT&CK Detection Rules Engine:** Ingest open-source Sigma, Elastic, Splunk, Anvilogic Forge, Sublime, and Panther rule catalogs into a sub-millisecond SQLite FTS5 index with 6 server-defense profiles.
- **Postman-Style Encrypted Server / SSH / Env Vault:** Manage named servers (Host, SSH Port, User, SSH Key or Password encrypted at rest with Fernet AES-128), custom `{{VARIABLE}}` rows, and standard Postman v2 Environment JSON import/export (redacted by default).
- **Read-Only Host, Multi-CVE & Remote Collectors:** Inspect local listening sockets, firewall status, config/dependency hygiene (`React2Shell CVE-2025-55182`, `OpenSSH CVE-2024-6387`), Windows IIS / .NET Framework posture (**NemesIIS `CVE-2026-142748` + Autohunt Worm IoCs & KB matrix**, **IIS2Bleed `CVE-2026-145705`**, **`CVE-2026-105519`**), **NGINX2Root (`CVE-2026-123007`, `CVE-2026-123633`, `CVE-2026-123634`, `CVE-2026-113425`)**, **Redis (`CVE-2026-25243`, `CVE-2025-49844`)**, **PostgreSQL (`CVE-2026-6460`, `CVE-2026-2005`)**, **Kubernetes (`CVE-2026-124275`, `CVE-2026-126533`)**, plus Dec 2026 KEV checks (**OpenPanel `CVE-2026-156530`**, **Oracle24Shell `CVE-2026-127507`**, **FortiWeb `CVE-2026-142383`**, **Cisco ASA `CVE-2026-131524`**, **Mitel MiCollab**, **SAP**, **vCenter**, **ONLYOFFICE**), **Java** (**Java4Shell `CVE-2026-114938`**, **Tomcat `CVE-2026-135281`**, **Struts `CVE-2026-104711`**, **Spring `CVE-2026-59270`/`59409`**), and **PHP** (Dec 2026 15-CVE batch `CVE-2026-151113`/`150630`/`150691`/`128988`/`151070` & **PHP2Shell `CVE-2026-109618`/`109619`**), **Node.js 26 (`CVE-2026-143945`)**, **ServiceNow AI (`CVE-2026-138442`)**, and Dec 23 KEV (**Movable Type**, **Quantum CatDV**, **Mitel `CVE-2026-158912`**), and **MongoDB Ops Manager (`CVE-2026-155101`)**, **Windows SMB 3.1.1 (`CVE-2026-126983` / `ADV260003`)**, **Exchange OWA (`CVE-2026-145693`)**, **PaperCut NG/MF**, **Trellix HX**, **Linux NFS (`CVE-2026-99362`)**, and **Barracuda ESG (`CVE-2026-151754`)**, and **Apple BoringSSL Glue Code (`CVE-2026-114015`)**, **RSA Authentication Manager (`CVE-2026-103052`)**, **Samba (`CVE-2026-125632`)**, and **Proxmox VE (`CVE-2026-157312`)**, **PaperCut (`CVE-2026-160620/160619`)**, **Apache ActiveMQ (`CVE-2026-149118`)**, **Rocket RTE Web (`CVE-2026-155261`)**, **Anacron (`CVE-2026-159651`)**, and **PyPI `adalflow` / npm `CryRaster`** supply-chain checks, plus **Claude Desktop "Umber Finch" (`umber-finch.bin`)**, **SonicWall SMA 1000 (`CVE-2026-152654`, CISA KEV)**, **ByteDance UI-TARS AI Agent (`CVE-2026-81735`)**, **Rapid7 Velociraptor (`CVE-2026-156984`)**, **Apache Axis (`CVE-2026-90436`)**, **CAREL boss (`CVE-2026-149358`)**, and **Nu HTML Checker (`CVE-2026-161211`)**, **Linux `glibc` (`CVE-2026-136270`)**, **Linux Netfilter "BunkerBuster" (`CVE-2026-157642`)**, **Ubiquiti UniFi OS (`CVE-2026-162355`)**, **Apache Syncope (`CVE-2026-149407`) / GLPI KEV**, and **macOS RPG Stealer**, **VMware vCenter (`CVE-2026-149566`, CISA KEV)**, **Kroki Server (`CVE-2026-162920`)**, **Cinc Server (`CVE-2026-160458`)**, and **COPA-DATA zenon (`CVE-2026-162487`)**, **HaloPSA "Halo2Shell" (`CVE-2026-160777`, CISA KEV)**, **CyberPanel (`CVE-2027-21410`)**, and **Trellix HX (`CVE-2026-13403`/`107101`/`107105`, CISA KEV)**, **PaperCut (`CVE-2026-94182`)**, **Apple WebKit "d0wnp0ur" (`CVE-2026-132519`)**, and **Foxit/MSPbots Entra ID cross-tenant abuse** checks, backed by **75 log-hunting signatures** + hardened MCP prompt-injection sanitizer and zero-dependency Bash & PowerShell collectors.
- **Real-Time SOC Console & Log Watcher:** Live 2-second `psutil` CPU/RAM/Disk/Network/TCP sparklines + streaming MITRE-mapped log alerts over Server-Sent Events (`/api/stream`).
- **REA (`morluto/rea`) Static Artifact Triage:** Inspect suspicious binaries, JavaScript/Electron apps, archives, and .NET assemblies safely without executing untrusted payloads.
- **Agent-Native MCP Server:** 10-tool Stdio JSON-RPC 2.0 MCP Server (`enixera-sec-bot-mcp`) + portable `SKILL.md`.

## Quickstart

```bash
# 1. Install standalone package (with SSH, Fernet encryption & live telemetry extras)
pip install -e ".[ssh]"

# 2. Copy environment template & choose your database backend
cp .env.example .env

# 3. Verify CLI & run a safe read-only host audit
enixera-sec-bot --version
enixera-sec-bot audit host

# 4. Launch the Real-Time SOC Console (http://127.0.0.1:4788)
enixera-sec-bot dashboard --port 4788
```

## Documentation Website (`github.io`)

The interactive 3-column documentation portal lives in [`docs/`](./docs/index.html) and ships with `.github/workflows/pages.yml` ready for **GitHub Pages**:

1. Push this repository to GitHub (`main` branch).
2. Open **Settings → Pages → Build and deployment → Source: GitHub Actions**.
3. GitHub automatically publishes your documentation site at `https://<your-org>.github.io/Enixera-Sec-Bot/`.

Preview docs locally:
```bash
python -m http.server 4173 --directory docs
# Open http://127.0.0.1:4173
```

## Responsible Defensive Use & License

Enixera-Sec-Bot is governed by the **[Enixera Non-Commercial & Lawful Defensive Use License](LICENSE)**:

- **Personal & Internal Team Use Only:** Free for personal study and internal defensive auditing within your own team on infrastructure you own or are explicitly authorized to inspect.
- **No Misuse / Unlawful Activity:** Strictly prohibited from any malicious, offensive, or unauthorized use.
- **No Commercial Use or Resale:** Strictly prohibited from selling, reselling, commercial SaaS hosting, or any for-profit exploitation.
- **Full Version & Commercial License:** For the **Full Version** or commercial/enterprise licensing, please contact the official **Enixera Page**.
- **Third-Party Notices & Attributions:** See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for open-source dependency licenses (BSD/MIT/Apache/LGPL) and trademark disclaimers.

Built-in static secret checks are heuristic-only and do not replace dedicated secret scanners (`gitleaks`, `trufflehog`).
