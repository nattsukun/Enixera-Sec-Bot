---
name: enixera-sec-bot
description: Standalone AI Server Security CLI, MCP Server, Postman-Style Encrypted SSH Vault, MITRE ATT&CK FTS5 Rules Engine, and Bring-Your-Own-DB (BYODB) SOC Console.
---

# Enixera-Sec-Bot Skill

Use `enixera-sec-bot` to audit server security posture (read-only), hunt logs against MITRE ATT&CK signatures, triage suspicious artifacts with `morluto/rea`, manage encrypted SSH server environments, and persist scans to your own database (`sqlite`, `postgres`, `http-nosql`, or `webhook`).

## Safety Invariants
1. **Strictly Read-Only by Default**: Host audits and SSH checks never modify firewall rules, users, services, or system configs. All remediation steps are generated as reviewable dry-run playbooks.
2. **Encrypted Secrets at Rest**: SSH passwords and secret environment variables are encrypted locally with Fernet (AES-128-CBC + HMAC-SHA256) and are NEVER synced to external databases.
3. **Versioned Reports**: Scheduled scans automatically increment `_v1`, `_v2`, etc. without overwriting historical reports.

## Common CLI Commands
```bash
# Ingest MITRE ATT&CK Detection Rules workbook into SQLite FTS5
enixera-sec-bot --json rules ingest --xlsx data/mitre_rules.xlsx

# Search rules & check MITRE coverage
enixera-sec-bot --json rules search --query "ssh brute force" --profile linux-server
enixera-sec-bot --json rules coverage --profile linux-server

# Run read-only host audit & save to configured BYODB backend
enixera-sec-bot --json audit host --profile linux-server --save-db

# Hunt logs for 18 MITRE ATT&CK signatures
enixera-sec-bot --json hunt /var/log/auth.log /var/log/nginx/access.log

# Manage Postman-style encrypted SSH environments
enixera-sec-bot --json env set --name Prod-API --host 10.0.0.25 --user ubuntu --profile linux-server
enixera-sec-bot --json env test <env_id>
enixera-sec-bot --json env audit-ssh <env_id>

# Check Bring-Your-Own-DB status & launch Real-Time SOC Console
enixera-sec-bot --json db status
enixera-sec-bot dashboard --host 127.0.0.1 --port 4788
```
