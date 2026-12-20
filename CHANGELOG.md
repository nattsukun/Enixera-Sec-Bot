# Changelog (`Enixera-Sec-Bot`)

## v0.5.0 — 2026-12-20
- **2026 Critical Server CVE Expansion (29 Log Signatures + Version Evaluators + Remote Linux Collectors):**
  - **NGINX2Root (`CVE-2026-123007`, `CVE-2026-123633`, `CVE-2026-123634`, `CVE-2026-113425`):** Added `evaluate_nginx_version_cve()` checking vulnerable `< 1.30.7` (stable) / `< 1.31.9` (mainline) with HTTP/2 config severity escalation (`CRITICAL` when `http2` is configured), `nginx -v` telemetry in `collectors/collect_linux.sh` & `ssh_runner.py`, and `SG-NGINX-HTTP2-EXPLOIT` worker crash/overflow log signature.
  - **Redis (`CVE-2026-25243` `RESTORE` double-free & `CVE-2025-49844` RediShell):** Added `evaluate_redis_version_cve()` (`< 7.2.14 / 7.4.9 / 8.2.6 / 8.4.3 / 8.6.3`), `redis-server --version` collector telemetry, and `SG-REDIS-RESTORE-RDB` RDB/zipmap/Lua UAF log detection.
  - **PostgreSQL (`CVE-2026-6460`, `CVE-2026-2005` `pgcrypto`, Nov 2026 cumulative):** Added `evaluate_postgres_version_cve()` (`< 18.7 / 17.12 / 16.16 / 15.20 / 14.25`), `psql --version` collector telemetry, and `SG-POSTGRES-PGCRYPTO-DDL` log detection (`pgp_pub_decrypt` / `COPY TO PROGRAM` / type-confusion DDL).
  - **Kubernetes Control Plane (`CVE-2026-124275` apiserver JSONPath race & `CVE-2026-126533` GC token disclosure):** Added `evaluate_k8s_version_cve()` (`< 1.37.4 / 1.36.8 / 1.35.12`), `kubelet`/`kubectl` collector telemetry, and `SG-K8S-CONTROLPLANE-ABUSE` log signature.
- **Privacy & Legal Hardening (included from v0.4.x maintenance):**
  - Eliminated `/api/status` 45s cold stall, added `StandaloneConsoleServer` port guard, live scan timers, auto-loaded BYODB scan history, privacy-redacted TH/EN walkthrough videos (`_v2`) embedded in `docs/`, and `THIRD_PARTY_NOTICES.md`.

## v0.4.0 — 2026-12-13
- **Multi-CVE Server Detection Suite (25 Log Signatures + Posture/Snapshot/Dependency Evaluators):**
  - **NemesIIS (`CVE-2026-142748`, CVSS 9.8):** Added read-only Windows IIS (`W3SVC`) / classic ASP.NET (.NET Framework 3.5 / 4.6.2–4.8.1) patch check (`>= 2026-12-08`), pending OS reboot alert, `w3wp.exe` compiler/shell child process detection (`csc.exe`, `vbc.exe`, `cmd.exe`, `powershell.exe`, `whoami.exe`), IIS W3C malformed ASP.NET URI probe detection, and updated `collectors/collect_windows.ps1`.
  - **IIS2Bleed (`CVE-2026-145705`) & `CVE-2026-105519`:** Added Windows `HTTP.sys` patch/exposure detection plus HTTP shortname (`WEB~1.CONFIG`) / multipart `Range` / `404.7`→`206` log probes.
  - **React2Shell (`CVE-2025-55182`, CVSS 10.0):** Added React Server Components & Next.js `package.json` dependency audit (`react-server-dom-*` / `next` version ranges) and Node.js shell-spawn / RSC log signatures.
  - **Apache Tomcat (`CVE-2024-50379` / `CVE-2025-24813`), Redis RCE & OpenSSH (`CVE-2024-6387` regreSSHion):** Added Tomcat `PUT`/JSP/deserialization log probes, Redis `CONFIG SET`/module/Lua signatures, OpenSSH version check (`8.5p1`–`9.7p1` + `LoginGraceTime`) and `collectors/collect_linux.sh` `ssh -V` telemetry.
- **Documentation & Governance:**
  - Updated bilingual EN/TH docs (`v0.4`), portable `SKILL.md`, and switched license to **Enixera Non-Commercial & Lawful Defensive Use License v1.0** (Personal & Internal Team Use Only; contact **Enixera Page** for Full Version / Commercial License).

## v0.3.0 — 2026-12-02
- Initial standalone public release: Bring-Your-Own-DB (BYODB) adapter (`sqlite`, `postgres`, `http-nosql`, `webhook`), Fernet-encrypted Postman-style SSH Env Vault, 10-tool Stdio MCP Server, Real-Time Dark-Luxury SOC Console (`:4788`), and bilingual EN/TH GitHub Pages documentation.
