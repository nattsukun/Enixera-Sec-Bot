# Changelog (`Enixera-Sec-Bot`)

## v0.5.18 — 2027-01-02
- **Jan 2, 2027 iOS 27 Exploit Kit, Cross-Tenant Entra ID & CISA KEV Chain Suite (75 Log Signatures Milestone + Hardened MCP Sanitizer):**
  - **Apple WebKit "d0wnp0ur" iOS 27 (`CVE-2026-132519`, CVSS 8.8, Active Exploitation):** Added `SG-APPLE-WEBKIT-D0WNP0UR-IOS27` (patched in iOS/iPadOS `27.3`).
  - **Foxit Admin Console / MSPbots / Microsoft Entra ID Cross-Tenant Abuse:** Added `SG-ENTRA-CROSS-TENANT-MSP-ABUSE` detecting stolen client secrets & cross-tenant OAuth abuse.
  - **CISA KEV Chain Enrichments (due Jan 2, 2027):** Enriched `SG-TRELLIX-HX-RCE-0DAY` with `CVE-2026-107101`/`CVE-2026-107105` (CVSS 9.2) and `SG-PAPERCUT-AI-CHAIN-0DAY` with `CVE-2026-94182`.

## v0.5.17 — 2027-01-01
- **New Year 2027 Opening CISA KEV & Server Panel Suite (73 Log Signatures + Hardened MCP Sanitizer):**
  - **HaloPSA "Halo2Shell" (`CVE-2026-160777`, CISA KEV due Jan 3, 2027):** Added `SG-HALOPSA-HALO2SHELL-RCE` detecting `/api/Tickets` unauthenticated auth bypass, SQL ops, admin API app creation, and password reset probes.
  - **CyberPanel (`CVE-2027-21410`, CVSS 8.7, `< 3.0.9`):** Added `SG-CYBERPANEL-CMDI-RCE` (first major 2027 server panel OS command injection CVE).
  - **Trellix HX (`CVE-2026-13403`, CISA KEV due Jan 2, 2027):** Enriched `SG-TRELLIX-HX-RCE-0DAY` with official CVE ID and SSRF indicator.

## v0.5.16 — 2026-12-31
- **New Year's Eve CISA KEV & CVSS 9.8 Critical Suite (71 Log Signatures + Hardened MCP Sanitizer):**
  - **VMware vCenter (`CVE-2026-149566`, CVSS 7.2, CISA KEV Dec 30, due Jan 2, 2027):** Added `SG-VCENTER-SENDMAIL-CMDI` (patched in `9.1.2.0100` / `9.0.2.0400` / `8.0 U3n`).
  - **Kroki Server (`CVE-2026-162920`, CVSS 9.8):** Added `SG-KROKI-TIKZ-RCE` (patched in `0.37.1`).
  - **Cinc Server (`CVE-2026-160458`, CVSS 9.8):** Added `SG-CINC-OCID-HARDCODED-KEY` (upgrade `oc-id` front-end to `15.10.136` + rotate secrets).
  - **COPA-DATA zenon (`CVE-2026-162487`, CVSS 9.8):** Added `SG-COPADATA-ZENON-DEFAULT-SQL` (`ZENON_2022` SQL Server default credentials).

## v0.5.15 — 2026-12-30
- **Dec 30 Evening Linux Kernel/glibc, UniFi OS & AI-Dev Stealer Suite (67 Log Signatures + Hardened MCP Sanitizer):**
  - **Linux `glibc` 26-Year-Old Root LPE (`CVE-2026-136270`):** Added `SG-LINUX-GLIBC-LOCALE-LPE` (Debian, Ubuntu, RHEL, Fedora default installs).
  - **Linux Kernel Netfilter "BunkerBuster" (`CVE-2026-157642`):** Added `SG-LINUX-NETFILTER-BUNKERBUSTER` (12-year-old IPv6 firewall bypass).
  - **Ubiquiti UniFi OS (`CVE-2026-162355`, CVSS 9.6, Bulletin 075):** Added `SG-UBIQUITI-UNIFI-PATH-CTRL` (`<= 6.1.12`; fixed in `6.1.13` / `5.2.18` / `6.0.27`).
  - **Apache Syncope (`CVE-2026-149407`, ASF Breach) & Teclib GLPI (CISA KEV Dec 30):** Added `SG-APACHE-SYNCOPE-GLPI-KEV`.
  - **macOS "RPG Stealer" (Jamf Dec 30):** Added `SG-MACOS-RPG-STEALER-AICODE` (ClickFix fake Chrome updater targeting Claude Code / GitHub Copilot tokens).

## v0.5.14 — 2026-12-30
- **Dec 30 CISA KEV, AI Agent & DFIR Security Suite (62 Log Signatures + Hardened MCP Sanitizer):**
  - **SonicWall SMA 1000 (`CVE-2026-152654`, CVSS 9.8, CISA KEV Dec 29):** Added `SG-SONICWALL-SMA1000-AUTHBYPASS` detecting Management Console REST API authentication bypass & SSH takeover indicators.
  - **ByteDance UI-TARS AI Agent (`CVE-2026-81735`, Critical, Active Exploitation):** Added `SG-BYTEDANCE-UITARS-AGENT-RCE` detecting unauthenticated command execution probes.
  - **Rapid7 Velociraptor (`CVE-2026-156984`, CVSS 9.6):** Added `SG-VELOCIRAPTOR-DEBUG-XSS` detecting stored XSS payloads targeting `/debug/` diagnostic logs.
  - **Apache Axis (`CVE-2026-90436`), CAREL boss (`CVE-2026-149358`, CISA KEV Dec 29) & Nu HTML Checker (`CVE-2026-161211`, `< 26.12.22`):** Added `SG-AXIS-CAREL-NUHTML-KEV`.

## v0.5.13 — 2026-12-30
- **Claude Desktop "Umber Finch" (`umber-finch.bin`) Read-Only Endpoint Artifact & Log Detector (58 Log Signatures + Hardened MCP Sanitizer):**
  - Added `evaluate_claude_umber_finch_artifact()` in `host_audit.py` (wired into `snapshot_analyzer.py` via `claude_desktop_artifacts`) to detect leftover `umber-finch.bin` binaries or `app.asar` references from Anthropic's Dec 15–27, 2026 anti-fraud fingerprinting test and guide clean updates (`claude.ai/download` / `apt`).
  - Added `SG-CLAUDE-UMBER-FINCH-TELEMETRY` in `log_hunter.py` (58 total read-only signatures).

## v0.5.12 — 2026-12-29
- **Dec 27–29 Catch-Up & Supply-Chain Suite (57 Log Signatures + Hardened MCP Sanitizer):**
  - **PaperCut NG/MF (`CVE-2026-160620`, `CVE-2026-160619`, CVSS 9.2):** Updated evaluator & signature with Dec 29 official CVE IDs (`26.0.8` / `25.0.15`).
  - **Apache ActiveMQ (`CVE-2026-149118`, Critical):** Added `evaluate_activemq_version_cve()` (`< 5.19.13 / < 6.4.1`) + `SG-ACTIVEMQ-WEBSOCKET-RCE`.
  - **Anacron Supply-Chain Backdoor (`CVE-2026-159651`, CVSS 7.0 High):** Added `evaluate_anacron_version_cve()` (`2.3-46`–`2.3-53`, `2.3-50ubuntu1`; fixed in `2.3-53.1` / `2.3-50ubuntu1.1`) + `SG-ANACRON-SUPPLYCHAIN-LPE`.
  - **Rocket RTE Web (`CVE-2026-155261`, CVSS 7.2) & Dev Supply-Chain Malware:** Added `SG-ROCKET-RTE-WS-PROXY` and `SG-PYPI-NPM-MALWARE-SUPPLYCHAIN` (PyPI `adalflow` stealer & npm `CryRaster`/`CryBound` RAT).

## v0.5.11 — 2026-12-26
- **Proxmox VE Container Escape (`CVE-2026-157312`) Consolidated Release (53 Log Signatures + Hardened MCP Sanitizer):**
  - Added `SG-PROXMOX-CT-ESCAPE` detecting container console / `pct` / `lxc-console` / `termproxy` host-root escape indicators.
  - Consolidated milestone spanning `v0.5.7` (Apple BoringSSL `CVE-2026-114015`), `v0.5.8`–`v0.5.9` (Hardened MCP Indirect Prompt-Injection Sanitizer), `v0.5.10` (RSA Auth Manager `CVE-2026-103052` & Samba `CVE-2026-125632`), and `v0.5.11` (Proxmox VE `CVE-2026-157312`).

## v0.5.10 — 2026-12-26
- **RSA Authentication Manager & Samba Server CVE Suite (52 Log Signatures total):**
  - **RSA Authentication Manager (`CVE-2026-103052`, CVSS 9.8):** Added `SG-RSA-AUTHMGR-AXIS-RCE` detecting CT-KIP / bundled Apache Axis unauthenticated RCE probes (`8.7/8.8/8.9` and older).
  - **Samba Server (`CVE-2026-125632`):** Added `SG-SAMBA-MEMLEAK-CVE` detecting unauthenticated server memory disclosure (up to 8 KiB/request, affects versions since `3.4.0`).

## v0.5.9 — 2026-12-25
- **Hardened MCP Prompt-Injection Sanitizer (Red-Team Bypass Fixes):**
  - Added modern chat-template token neutralization (`<|im_start|>`, `<|im_end|>`, `<|eot_id|>`, `<|start_header_id|>`, `<|endoftext|>`, `<s>`/`</s>`, `<tool_result>`, `<thinking>`, `Human:`/`Assistant:`).
  - Added Unicode NFKC normalization (blocks fullwidth `<ｓｙｓｔｅｍ>` bypasses) + soft-hyphen `\u00ad` stripping.
  - Added normalized detection probe decoding HTML entities (`&lt;system&gt;`), URL-encoding (`%3Csystem%3E`), Cyrillic/Greek confusable homoglyphs, and split-line whitespace.
  - Extended `sanitize_payload()` to sanitize **JSON dict keys** and wrapped MCP **error responses** through `wrap_mcp_output()`.

## v0.5.8 — 2026-12-25
- **MCP Indirect Prompt-Injection Defense (`core/output_sanitizer.py`):**
  - Strips ANSI escape codes, zero-width / bidi override Unicode characters, and non-printable control chars from untrusted log excerpts and MCP tool outputs.
  - Neutralizes spoofed LLM role/delimiter tags (`<system>`, `[INST]`, `<<SYS>>`, `### System:`) into `[NEUTRALIZED_TAG:...]` and flags indirect prompt-injection heuristics (`ignore_instructions`, `role_override`, `secret_exfil`, `command_coercion`).
  - Wraps every MCP `tools/call` payload with an explicit `_security_boundary` (`trust: "untrusted-data-only"`) envelope without breaking existing JSON schemas.
  - Wired `sanitize_untrusted_text()` into `log_hunter.py` excerpts (`[:260]`).

## v0.5.7 — 2026-12-25
- **Apple BoringSSL Glue Code (`CVE-2026-114015`, CVSS 8.1) Detection (50 Log Signatures milestone):**
  - Added `SG-APPLE-BORINGSSL-TLS-BYPASS` detecting `_boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs`, skipped/invalid leaf cert parsing, and AirDrop TLS bypass indicators (note: affects Apple OS glue code, NOT upstream Google BoringSSL).

## v0.5.6 — 2026-12-24
- **Windows SMB 3.1.1 Unpatched Zero-Day & Dec 24 Breaking Radar (49 Log Signatures total):**
  - **Windows SMB 3.1.1 (`CVE-2026-126983` / `ADV260003`):** Added `evaluate_windows_smb_cve_2026_126983()` checking `encrypt_data`, `enable_multichannel`, `signing_algorithms` (AES-GMAC), and RDMA (`0x27` BSOD guardrail) + `SG-SMB-AESGMAC-NONCE-REUSE`.
  - **PaperCut NG/MF Dec 2026 AI-Assisted Zero-Day:** Added `evaluate_papercut_version_cve()` (`< 25.0.15 / < 26.0.8`) + `SG-PAPERCUT-AI-CHAIN-0DAY`.
  - **Additional Zero-Day Log Signatures:** Added `SG-EXCHANGE-OWA-XSS-0DAY` (`CVE-2026-145693`), `SG-TRELLIX-HX-RCE-0DAY` (CVSS 10.0), and `SG-LINUX-NFS-BARRACUDA-0DAY` (Linux Kernel NFS `CVE-2026-99362` & Barracuda ESG `CVE-2026-151754`).
  - Wired `smb_config` and `papercut_version` into `snapshot_analyzer.py`.

## v0.5.5 — 2026-12-24
- **MongoDB Ops Manager (`CVE-2026-155101`, CVSS 9.8) Detection (44 Log Signatures total):**
  - Added `evaluate_mongodb_ops_manager_cve()` checking vulnerable Ops Manager `8.0.0–8.0.28` (`< 8.0.29`) & `9.0.0–9.0.2` (`< 9.0.3`), verifying `mms.user.invitationOnly=true` mitigation posture (noting MongoDB Server & Atlas are not affected).
  - Added `SG-MONGODB-OPSMGR-RESET-ABUSE` detecting Unicode case-fold twin characters (`ı`/`ſ`/`K`, `%c4%b1`, `%c5%bf`) in password reset logs + wired `ops_manager_version` & `ops_manager_conf` into `snapshot_analyzer.py`.

## v0.5.4 — 2026-12-24
- **Dec 22–24 CISA KEV, Node.js 26 & ServiceNow AI Critical CVE Suite (43 Log Signatures total):**
  - **Node.js 26 (`CVE-2026-143945`, CVSS 9.8):** Added `evaluate_nodejs_version_cve()` (`26.x < 26.15.1` V8 `JSON.parse()` Use-After-Free) + `SG-NODEJS-V8-JSON-UAF` log signature & `snapshot_analyzer.py` hook (`node_version`).
  - **ServiceNow AI Platform (`CVE-2026-138442`, CVSS 10.0, CISA KEV Dec 22):** Added `SG-SERVICENOW-AI-SANDBOX` detecting pre-auth unsafe reflection / sandbox escape probes.
  - **CISA KEV Dec 23 (BOD 26-04 due Dec 26):** Added `SG-MOVABLETYPE-CATDV-KEV` (Six Apart Movable Type `CVE-2026-144980`/`CVE-2026-125615` & Quantum CatDV Server `CVE-2026-156441`/`CVE-2026-156442`), updated `SG-MITEL-MICOLLAB-CMD` with `CVE-2026-158912` (CVSS 10.0), and enriched `SG-ORACLE-XDB-24SHELL` with `qmhParseAuth`.

## v0.5.3 — 2026-12-23
- **Java & PHP 2026 Critical CVE Suite (40 Log Signatures total):**
  - **Java4Shell (`CVE-2026-114938`):** Added `evaluate_java_jvm_cve()` checking unpatched HotSpot JVM branches (`< 8u471 / 11.0.29 / 17.0.17 / 21.0.9 / 25.0.1`), AVX-512 CPU flag risk scoring, and `-XX:-UseBASE64Intrinsics` workaround recognition + `SG-JAVA4SHELL-BASE64-CRASH` log signature.
  - **Java Frameworks (`SG-JAVA-STRUTS-SPRING-RCE`):** Detects Apache Struts OGNL (`CVE-2026-104711`), Spring Security LDAP RCE (`CVE-2026-59270`), Spring Boot Actuator `/actuator/heapdump` exposure (`CVE-2026-59409`), and Apache Tomcat HTTP/2 (`CVE-2026-135281`).
  - **PHP Dec 2026 15-CVE Batch & PHP2Shell (`CVE-2026-151113`, `CVE-2026-150630`, `CVE-2026-150691`, `CVE-2026-128988`, `CVE-2026-151070`, `CVE-2026-109618`/`109619`):** Added `evaluate_php_version_cve()` checking `< 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1`, Apache `mod_php` & `opcache.jit` config risk escalation + `SG-PHP-MODPHP-JIT-CRASH` and `SG-PHP-MULTIBYTE-INJECT` log signatures.
  - Wired `php_version` (`php_ini`, `apache_modules`) and `java_version` (`jvm_opts`, `cpu_flags`) into `snapshot_analyzer.py` + updated EN/TH docs & `SKILL.md`.

## v0.5.2 — 2026-12-22
- **Dec 21–22 CISA KEV & Enterprise Critical CVE Suite (36 Log Signatures total):**
  - **OpenPanel (`CVE-2026-156530`, CVSS 9.9):** `evaluate_openpanel_version_cve()` (`< 3.38.0`) + `SG-OPENPANEL-SANDBOX-ESCAPE` (`globalThis`/`Reflect` webhook JS sandbox escape).
  - **Oracle Database Oracle24Shell (`CVE-2026-127507`, CVSS 9.8):** `evaluate_oracle_db_version_cve()` (`< 19.33 / 23.26.4`) + `SG-ORACLE-XDB-24SHELL`.
  - **Fortinet FortiWeb (`CVE-2026-142383`, CVSS 9.8):** `evaluate_fortiweb_version_cve()` (`< 8.0.6 / 7.6.10 / 7.4.14 / 7.2.13`) + `SG-FORTIWEB-AUTH-BYPASS`.
  - **Enterprise KEV Log Signatures:** Added `SG-CISCO-ASA-VPN-OVERFLOW` (`CVE-2026-131524`, CVSS 10.0), `SG-MITEL-MICOLLAB-CMD` (`CVE-2026-155120`, `CVE-2026-155121`, `CVE-2026-146888`), and `SG-ENTERPRISE-AUTH-RCE` (SAP NetWeaver `CVE-2026-120017`, VMware vCenter `CVE-2026-123903`, ONLYOFFICE `CVE-2026-142119`).
  - Wired `openpanel_version`, `oracle_version`, and `fortiweb_version` into `snapshot_analyzer.py` + updated bilingual EN/TH docs & `SKILL.md`.

## v0.5.1 — 2026-12-21
- **NemesIIS Autohunt Worm Advisory Update (ThaiCERT Dec 15, 2026 — 30 Log Signatures):**
  - **New IoC Log Signature (`SG-IIS-NEMESIIS-AUTOHUNT-IOC`):** Detects User-Agent `autohunt/1.0`, C2/dropper `x.trustx.cc` / `iispost.php`, persistence tasks `WinDefUpd` / `WinDefUpdBoot`, hidden local admin `nmsadm`, and suspicious filenames (`iis.exe`, `iisadmin.exe.exe`, `iisadmin.exe`, `dll.exe`).
  - **Official Dec 8 `.NET` KB Verification:** `evaluate_nemesiis_posture()` now explicitly verifies `KB5137282` (WS2025), `KB5137284`/`KB5137287` (WS2022), `KB5137289`/`KB5137290` (WS2019), and `KB5137295`/`KB5134786` (WS2016) plus `local_admins` (`nmsadm`) & `scheduled_tasks` (`WinDefUpd*`) checks.
  - **ASP.NET `web.config` Mitigation Checks (`evaluate_nemesiis_web_config`):** Flags `urlLinePragmas="true"` and `Switch.System.IO.UseLegacyPathHandling=true` in both directory config audits and offline snapshots.
  - **Windows Collector (`collectors/collect_windows.ps1`):** Added read-only `local_admins` (`Get-LocalGroupMember`) and `defender_exclusions` (`Get-MpPreference`) collection.
  - **Docs / Advisory Update:** Added bilingual EN/TH **NemesIIS Autohunt Advisory & KB Matrix** to GitHub Pages manual (`docs/`), updated top-right GitHub link & clone URLs, and enabled cookieless Cloudflare Web Analytics.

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
