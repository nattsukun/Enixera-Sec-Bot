# Changelog (`Enixera-Sec-Bot`)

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
