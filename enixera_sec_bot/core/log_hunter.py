"""Defensive server log threat hunter mapped directly to the 12,007 MITRE ATT&CK catalog."""

from __future__ import annotations

import collections
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from enixera_sec_bot.core.output_sanitizer import sanitize_untrusted_text
from enixera_sec_bot.core.rules_db import search_rules


@dataclass(frozen=True)
class DetectionSignature:
    sig_id: str
    title: str
    severity: str
    tactic: str
    technique_ids: tuple[str, ...]
    pattern: re.Pattern[str]
    mitre_query: str
    recommendation: str
    threshold: int = 1


SERVER_SIGNATURES: list[DetectionSignature] = [
    DetectionSignature(
        sig_id="SG-SSH-BRUTE",
        title="Repeated SSH Authentication Failures (Brute-Force / Credential Stuffing)",
        severity="high",
        tactic="Credential Access",
        technique_ids=("T1110.001", "T1021.004"),
        pattern=re.compile(r"(Failed password for|Invalid user|authentication failure.*sshd)", re.I),
        mitre_query="ssh brute force",
        recommendation="Block offending source IPs via firewall/fail2ban, enforce SSH key-only login, and audit successful logins from the same IP.",
        threshold=3,
    ),
    DetectionSignature(
        sig_id="SG-SSH-ROOT-LOGIN",
        title="Direct Root SSH Login Accepted",
        severity="high",
        tactic="Initial Access",
        technique_ids=("T1078", "T1021.004"),
        pattern=re.compile(r"Accepted (password|publickey|keyboard-interactive) for root from ", re.I),
        mitre_query="ssh root login",
        recommendation="Verify authorization immediately and set `PermitRootLogin no` in /etc/ssh/sshd_config.",
    ),
    DetectionSignature(
        sig_id="SG-REV-SHELL-DEVTCP",
        title="Interactive Reverse Shell / /dev/tcp Indicator",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1059.004", "T1071"),
        pattern=re.compile(r"(/dev/tcp/\d|bash\s+-i\s+>&|nc(\.traditional)?\s+.*-e\s+/(bin/)?(ba)?sh|mkfifo\s+/tmp/)", re.I),
        mitre_query="dev tcp reverse shell",
        recommendation="Isolate the host/container immediately, capture volatile process/network evidence, and rotate all host credentials.",
    ),
    DetectionSignature(
        sig_id="SG-CURL-PIPE-SH",
        title="Remote Script Download Piped Directly to Shell",
        severity="high",
        tactic="Execution",
        technique_ids=("T1059.004", "T1105"),
        pattern=re.compile(r"(curl|wget)\s+[^\n|]{4,}\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I),
        mitre_query="curl pipe bash",
        recommendation="Inspect the remote URL, check child processes and newly dropped binaries, and enforce egress allowlisting.",
    ),
    DetectionSignature(
        sig_id="SG-PS-ENCODED",
        title="Encoded or Obfuscated PowerShell Execution",
        severity="high",
        tactic="Execution",
        technique_ids=("T1059.001", "T1027"),
        pattern=re.compile(r"(powershell(\.exe)?|pwsh).*(-enc|-encodedcommand|frombase64string|downloadstring\(|iex\s*\()", re.I),
        mitre_query="encoded powershell",
        recommendation="Decode the Base64 payload offline, review Event ID 4104 script block logs, and check parent process lineage.",
    ),
    DetectionSignature(
        sig_id="SG-WIN-LSASS-DUMP",
        title="Credential Access / LSASS Memory Dump Indicator",
        severity="critical",
        tactic="Credential Access",
        technique_ids=("T1003.001",),
        pattern=re.compile(r"(sekurlsa|mimikatz|comsvcs\.dll.*minidump|procdump.*lsass|ntdsutil.*ifm)", re.I),
        mitre_query="lsass dump",
        recommendation="Treat host as compromised: isolate endpoint, reset exposed accounts & krbtgt if AD-joined, and enable Credential Guard / PPL.",
    ),
    DetectionSignature(
        sig_id="SG-LINUX-SHADOW-SUID",
        title="Linux /etc/shadow Access or SUID/Sudoers Tampering",
        severity="high",
        tactic="Privilege Escalation",
        technique_ids=("T1003.008", "T1548.001", "T1548.003"),
        pattern=re.compile(r"(/etc/shadow|chmod\s+[u+]*[4s]|visudo|echo\s+.*>>\s*/etc/sudoers)", re.I),
        mitre_query="etc shadow sudoers",
        recommendation="Audit /etc/sudoers, SUID binaries (`find / -perm -4000`), and PAM/auditd logs for unauthorized privilege escalation.",
    ),
    DetectionSignature(
        sig_id="SG-PERSIST-CRON-SYSTEMD",
        title="Suspicious Cron or Systemd Service Persistence Modification",
        severity="medium",
        tactic="Persistence",
        technique_ids=("T1053.003", "T1543.002"),
        pattern=re.compile(r"(crontab\s+-e|/etc/cron\.(d|daily|hourly)|/etc/systemd/system/.*\.service|systemctl\s+enable\s+)", re.I),
        mitre_query="cron systemd persistence",
        recommendation="Diff recently created/modified cron jobs and systemd unit files against your infrastructure-as-code baseline.",
    ),
    DetectionSignature(
        sig_id="SG-WEB-SQLI",
        title="Web Application SQL Injection Probe / Exploit",
        severity="high",
        tactic="Initial Access",
        technique_ids=("T1190",),
        pattern=re.compile(r"(union(\+|%20|\s)+select|'\s*or\s*'1'\s*=\s*'1|xp_cmdshell|information_schema\.tables|sleep\(\d+\))", re.I),
        mitre_query="sql injection",
        recommendation="Check application response codes (200 vs 400/403), enforce parameterized queries, and tighten WAF/rate limits.",
    ),
    DetectionSignature(
        sig_id="SG-WEB-TRAVERSAL",
        title="Web Path Traversal / Local File Inclusion Attempt",
        severity="high",
        tactic="Initial Access",
        technique_ids=("T1190", "T1083"),
        pattern=re.compile(r"(\.\./\.\./|\.\.%2f\.\.%2f|/etc/passwd|/proc/self/environ|win\.ini)", re.I),
        mitre_query="path traversal",
        recommendation="Verify target route rejects relative path segments, check HTTP response sizes, and patch affected web handlers.",
    ),
    DetectionSignature(
        sig_id="SG-WEB-SHELL",
        title="Potential Web Shell Upload or Command Execution",
        severity="critical",
        tactic="Persistence",
        technique_ids=("T1505.003", "T1190"),
        pattern=re.compile(r"(eval\s*\(\s*(base64_decode|\$_(POST|GET|REQUEST))|(\b(c99|r57|wso|b374k|webshell|shell)\.php\b)|\.php\?cmd=)", re.I),
        mitre_query="web shell",
        recommendation="Quarantine the web root file, triage the binary/script with REA, check file creation timestamps, and patch upload validation.",
    ),
    DetectionSignature(
        sig_id="SG-WEB-JNDI-SSRF",
        title="Log4Shell JNDI Injection or Cloud Metadata SSRF Attempt",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1552.005"),
        pattern=re.compile(r"(\$\{jndi:(ldap|ldaps|rmi|dns)://|169\.254\.169\.254/latest/meta-data|metadata\.google\.internal)", re.I),
        mitre_query="jndi metadata ssrf",
        recommendation="Confirm IMDSv2 enforcement on cloud hosts, patch Java/Log4j dependencies, and inspect outbound LDAP/DNS logs.",
    ),
    DetectionSignature(
        sig_id="SG-DOCKER-ESCAPE",
        title="Container Escape / Privileged Docker Socket Indicator",
        severity="critical",
        tactic="Privilege Escalation",
        technique_ids=("T1611", "T1610"),
        pattern=re.compile(r"(/var/run/docker\.sock|nsenter\s+--target\s+1|docker\s+run.*--privileged|chroot\s+/host)", re.I),
        mitre_query="container escape docker",
        recommendation="Terminate untrusted privileged containers, revoke mounted docker.sock access, and audit host namespace boundaries.",
    ),
    DetectionSignature(
        sig_id="SG-K8S-RBAC-ABUSE",
        title="Kubernetes Cluster-Admin Binding or Pod Exec Abuse",
        severity="high",
        tactic="Privilege Escalation",
        technique_ids=("T1078.004", "T1609"),
        pattern=re.compile(r"(cluster-admin|pods/exec|create.*clusterrolebinding|kubectl\s+get\s+secrets\s+--all-namespaces)", re.I),
        mitre_query="kubernetes cluster admin exec",
        recommendation="Audit K8s RBAC bindings, rotate exposed service-account tokens, and enable Kubernetes admission policies.",
    ),
    DetectionSignature(
        sig_id="SG-DEFENSE-IMPAIR",
        title="Defense Impairment or Log Clearing Activity",
        severity="critical",
        tactic="Defense Impairment",
        technique_ids=("T1562.001", "T1070.002", "T1562.004"),
        pattern=re.compile(r"(wevtutil\s+cl\b|history\s+-c|ufw\s+disable|systemctl\s+(stop|disable)\s+(auditd|firewalld|fail2ban)|setenforce\s+0|Set-MpPreference\s+-DisableRealtimeMonitoring)", re.I),
        mitre_query="disable firewall auditd clear log",
        recommendation="Investigate immediately as high-confidence adversary defense evasion; restore logging/firewall and inspect remote SIEM copies.",
    ),
    DetectionSignature(
        sig_id="SG-CRYPTOMINER",
        title="Unauthorized Cryptominer / Stratum Pool Activity",
        severity="high",
        tactic="Impact",
        technique_ids=("T1496",),
        pattern=re.compile(r"(stratum\+tcp://|xmrig|minerd|cryptonight|pool\.minexmr|hashvault\.pro)", re.I),
        mitre_query="cryptominer xmrig",
        recommendation="Kill miner processes, inspect cron/systemd/container persistence, and trace the initial access vector.",
    ),
    DetectionSignature(
        sig_id="SG-EXFIL-SENSITIVE",
        title="Potential Data Staging or Exfiltration of Sensitive Server Data",
        severity="high",
        tactic="Exfiltration",
        technique_ids=("T1560", "T1048", "T1041"),
        pattern=re.compile(r"(tar\s+-[a-z]*c[a-z]*\s+.*(/etc/|\.ssh|pg_dump|mysqldump)|curl\s+.*(-T|--upload-file)\s+|rclone\s+(copy|sync)\s+)", re.I),
        mitre_query="exfiltration archive curl",
        recommendation="Confirm whether backup transfer was authorized; inspect destination domains/IPs and revoke potentially leaked keys.",
    ),
    DetectionSignature(
        sig_id="SG-LATERAL-MOVEMENT",
        title="Suspicious Remote Execution / Lateral Movement Tooling",
        severity="high",
        tactic="Lateral Movement",
        technique_ids=("T1021.002", "T1021.006", "T1047"),
        pattern=re.compile(r"(psexec|wmiexec|smbexec|evil-winrm|sshpass\s+-p\s+|winrs\s+-r:)", re.I),
        mitre_query="lateral movement psexec winrm",
        recommendation="Audit source/destination hosts, check Kerberos/NTLM/SSH lateral sessions, and segment administrative protocols.",
    ),
    DetectionSignature(
        sig_id="SG-IIS-NEMESIIS-COMPILATION",
        title="NemesIIS (CVE-2026-142748): IIS Worker (w3wp.exe) Spawning .NET Compiler or Shell",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1059", "T1505.003"),
        pattern=re.compile(
            r"(w3wp\.exe.{0,240}\b(csc|vbc|cmd|powershell|pwsh|whoami|certutil|netstat|tasklist)\.exe\b|\b(csc|vbc)\.exe\b.{0,200}Temporary ASP\.NET Files)",
            re.I,
        ),
        mitre_query="w3wp csc vbc iis webshell",
        recommendation="Potential active NemesIIS (CVE-2026-142748) RCE: isolate host, install Dec 2026 .NET Framework updates, perform full host reboot, rotate ASP.NET machineKey secrets, and inspect Temporary ASP.NET Files.",
    ),
    DetectionSignature(
        sig_id="SG-IIS-NEMESIIS-URI-PROBE",
        title="NemesIIS (CVE-2026-142748): Malformed ASP.NET Dynamic Compilation URI Probe",
        severity="high",
        tactic="Initial Access",
        technique_ids=("T1190",),
        pattern=re.compile(
            r"(\.(aspx|ashx|asmx|axd|cshtml)\b[^\n]*(%0a|%0d|%e2%80%a8|%e2%80%a9|\\u202[89]|<%[%@]|\#line\s+))",
            re.I,
        ),
        mitre_query="iis aspnet exploitation uri",
        recommendation="Block malformed line-separator/directive breakout requests at WAF/reverse proxy, audit IIS w3wp.exe child processes, and verify Dec 2026 .NET Framework patch + full reboot.",
    ),
    DetectionSignature(
        sig_id="SG-IIS-BLEED-PROBE",
        title="IIS2Bleed (CVE-2026-145705) / Shortname Probe or HTTP.sys Range Anomaly",
        severity="high",
        tactic="Credential Access",
        technique_ids=("T1190", "T1552.001"),
        pattern=re.compile(
            r"(WEB~1\.CON|ASPNET~1|~[1-4]\.config\b|Range:\s*bytes=[^;\n]*,\s*-|\b404\.7\b.{0,120}\b206\b)",
            re.I,
        ),
        mitre_query="iis shortname web config range",
        recommendation="Apply Dec 2026 Windows cumulative updates (CVE-2026-145705 & CVE-2026-105519), disable 8.3 short filenames, enable IIS Enhanced Logging on Range headers, and rotate ASP.NET machineKey.",
    ),
    DetectionSignature(
        sig_id="SG-WEB-REACT2SHELL",
        title="React2Shell (CVE-2025-55182): Next.js / React Server Components RCE Indicator",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"((node(\.exe)?|next-server).{0,180}\b(cmd\.exe|powershell\.exe|/bin/(ba)?sh|sh\s+-c)\b|(\$@|Next-Action|react-server-dom).{0,240}(child_process|execSync|spawnSync|mainModule|__proto__|constructor\.constructor))",
            re.I,
        ),
        mitre_query="nextjs react node spawn shell",
        recommendation="Upgrade React (19.0.1 / 19.1.2 / 19.2.1+) and Next.js to patched versions for CVE-2025-55182, isolate compromised Node containers, and rotate app/cloud secrets.",
    ),
    DetectionSignature(
        sig_id="SG-TOMCAT-RCE",
        title="Apache Tomcat Partial PUT / JSP Deploy / Java Shell RCE Indicator",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1505.003"),
        pattern=re.compile(
            r"(\"(PUT|MOVE|COPY)\s+[^\"]*\.(jsp|jspx|war|session)\b|org\.apache\.catalina\..*(ObjectInputStream|Deserialization|readonly=false)|java(\.exe)?\b.{0,180}\b(cmd\.exe|/bin/(ba)?sh|nc\s+-e)\b)",
            re.I,
        ),
        mitre_query="tomcat jsp put deserialization",
        recommendation="Upgrade Apache Tomcat (CVE-2024-50379 / CVE-2025-24813), enforce readonly=true on DefaultServlet, block untrusted PUT methods, and inspect /webapps/ROOT for dropped JSP webshells.",
    ),
    DetectionSignature(
        sig_id="SG-REDIS-RCE",
        title="Redis Unauthenticated CONFIG SET / Module / Lua RCE Abuse",
        severity="critical",
        tactic="Persistence",
        technique_ids=("T1190", "T1053.003", "T1059"),
        pattern=re.compile(
            r"(CONFIG\s+SET\s+(dir|dbfilename)\s+[^\n]*(cron|\.ssh|authorized_keys|root)|MODULE\s+LOAD\s+[^\n]*\.so\b|(EVAL|EVALSHA)\s+.*(os\.execute|io\.popen))",
            re.I,
        ),
        mitre_query="redis config set cron lua",
        recommendation="Bind Redis strictly to 127.0.0.1/private subnet with ACL authentication + TLS, disable CONFIG/MODULE/EVAL for untrusted clients, and audit cron + authorized_keys.",
    ),
    DetectionSignature(
        sig_id="SG-OPENSSH-REGRESSHION",
        title="OpenSSH (CVE-2024-6387 regreSSHion) Pre-Auth Signal Race / Crash Indicator",
        severity="high",
        tactic="Initial Access",
        technique_ids=("T1190", "T1021.004"),
        pattern=re.compile(
            r"(sshd\[\d+\]:.*(SIGSEGV|Segmentation fault|core dumped|fatal: Timeout before authentication for)|kernel:.*sshd\[\d+\]\s+segfault\s+at)",
            re.I,
        ),
        mitre_query="sshd segfault regresshion",
        recommendation="Upgrade OpenSSH >= 9.8p1 (or vendor-patched backport for CVE-2024-6387), temporarily set LoginGraceTime 0 if unpatched, and restrict SSH via firewall/VPN.",
    ),
    DetectionSignature(
        sig_id="SG-NGINX-HTTP2-EXPLOIT",
        title="NGINX2Root (CVE-2026-123007 / CVE-2026-123633): HTTP/2 or Resolver Worker Crash / Overflow",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1068"),
        pattern=re.compile(
            r"(nginx(?:\[\d+\]|:).*?(worker process \d+ exited on signal (11|6)|SIGSEGV|http2.*(window underflow|use-after-free)|drainbreak))",
            re.I,
        ),
        mitre_query="nginx worker segfault http2 overflow",
        recommendation="Upgrade NGINX >= 1.30.7 (stable) or >= 1.31.9 (mainline), disable HTTP/2 temporarily if unpatched, and inspect container/host for post-exploitation.",
    ),
    DetectionSignature(
        sig_id="SG-REDIS-RESTORE-RDB",
        title="Redis (CVE-2026-25243 / CVE-2025-49844 RediShell): RESTORE RDB Corruption or Lua UAF Abuse",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"(redis-server(?:\[\d+\]|:).*?(SIGSEGV|crashed by signal|zipmap|listpack.*corrupt)|(\bRESTORE\b.{0,120}(zipmap|stream-cg|RDB).*|redish?ell))",
            re.I,
        ),
        mitre_query="redis restore crash lua uaf",
        recommendation="Upgrade Redis >= 7.2.14 / 7.4.9 / 8.2.6 / 8.4.3 / 8.6.3 immediately, disable RESTORE/EVAL for untrusted clients, and isolate Redis behind TLS/VPN.",
    ),
    DetectionSignature(
        sig_id="SG-POSTGRES-PGCRYPTO-DDL",
        title="PostgreSQL (CVE-2026-6460 / CVE-2026-2005): pgcrypto Overflow, Type-Confusion DDL, or COPY PROGRAM",
        severity="critical",
        tactic="Privilege Escalation",
        technique_ids=("T1190", "T1068", "T1059"),
        pattern=re.compile(
            r"(postgres(?:\[\d+\]|:).*?(pgp_parse_pubenc_sesskey|pgp_pub_decrypt|Segmentation fault|COPY\s+.+\s+TO\s+PROGRAM|ALTER\s+TABLE\s+.+\s+SET\s+DATA\s+TYPE.*dblink))",
            re.I,
        ),
        mitre_query="postgresql copy to program pgcrypto escalation",
        recommendation="Upgrade PostgreSQL >= 18.7 / 17.12 / 16.16 / 15.20 / 14.25, revoke pg_execute_server_program, and audit pgcrypto/dblink role grants.",
    ),
    DetectionSignature(
        sig_id="SG-K8S-CONTROLPLANE-ABUSE",
        title="Kubernetes (CVE-2026-124275 / CVE-2026-126533): CRD JSONPath Race or GC Token Disclosure",
        severity="high",
        tactic="Credential Access",
        technique_ids=("T1190", "T1528"),
        pattern=re.compile(
            r"((kube-apiserver|kube-controller-manager).{0,220}(concurrent map read and map write|jsonpath.*panic|system:serviceaccount:kube-system:generic-garbage-collector|ownerReferences.*unauthorized))",
            re.I,
        ),
        mitre_query="kubernetes apiserver serviceaccount token rbac",
        recommendation="Upgrade Kubernetes control plane >= 1.37.4 / 1.36.8 / 1.35.12, restrict CustomResourceDefinition write RBAC, and rotate kube-controller-manager GC tokens.",
    ),
    DetectionSignature(
        sig_id="SG-IIS-NEMESIIS-AUTOHUNT-IOC",
        title="NemesIIS Autohunt Worm IoC (ThaiCERT Dec 2026): C2/UA, Persistence Task, nmsadm, or Dropped Binary",
        severity="critical",
        tactic="Command and Control",
        technique_ids=("T1190", "T1053.005", "T1136.001", "T1071.001"),
        pattern=re.compile(
            r"(autohunt/1\.0|x\.trustx(?:\[\.\]|\.)cc(?:/iispost\.php)?|\bWinDefUpd(?:Boot)?\b|\bnmsadm\b|\biisadmin\.exe\.exe\b|\b(?:iis|iisadmin|dll)\.exe\b)",
            re.I,
        ),
        mitre_query="nemesiis autohunt iis worm persistence",
        recommendation="ThaiCERT Dec 15, 2026 IoC match: verify binary path/signature/hash first, isolate host immediately, block x.trustx.cc outbound, remove unauthorized tasks/accounts, patch .NET (Dec 8 KBs) + IIS (Dec 10 OOB), reboot, and rotate machineKey/credentials.",
    ),
    DetectionSignature(
        sig_id="SG-OPENPANEL-SANDBOX-ESCAPE",
        title="OpenPanel (CVE-2026-156530): Webhook JS Template Sandbox Escape Indicator",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1059.007"),
        pattern=re.compile(
            r"(openpanel.{0,200}(globalThis|Reflect).{0,160}(webhook|template|constructor|process\.env)|webhook.{0,120}(globalThis\s*=|Reflect\s*=))",
            re.I,
        ),
        mitre_query="javascript sandbox escape webhook rce",
        recommendation="Upgrade OpenPanel >= 3.38.0 immediately, audit webhook template history, and rotate DB/Redis credentials.",
    ),
    DetectionSignature(
        sig_id="SG-ORACLE-XDB-24SHELL",
        title="Oracle Database Oracle24Shell (CVE-2026-127507): XML DB (XDB) Pre-Auth Exploitation Indicator",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1068"),
        pattern=re.compile(
            r"((xdb|tnslsnr|ora-0\d{4}|qmhParseAuth).{0,200}(xml\s*db|http.*overflow|ORA-07445|ORA-00600|core dumped|unauthenticated.*xdb|qmhParseAuth))",
            re.I,
        ),
        mitre_query="oracle xdb listener exploitation",
        recommendation="Apply Oracle Dec 2026 CPU patch (19.33+ / 23.26.4+), restrict Net Listener/XDB ports from external access, and review alert logs.",
    ),
    DetectionSignature(
        sig_id="SG-FORTIWEB-AUTH-BYPASS",
        title="Fortinet FortiWeb (CVE-2026-142383): Management UI Path Traversal / Auth Bypass Probe",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1078"),
        pattern=re.compile(
            r"(fwbcgi.{0,180}(\.\.%2f|\.\./|auth.?bypass)|/api/v2\.0/(?:cmdb|system)/admin.{0,140}(\.\.%2f|\.\./|401|200))",
            re.I,
        ),
        mitre_query="fortiweb path traversal auth bypass",
        recommendation="Upgrade FortiWeb to 8.0.6+ / 7.6.10+ / 7.4.14+ / 7.2.13+, isolate admin GUI off public internet, and audit rogue admin accounts.",
    ),
    DetectionSignature(
        sig_id="SG-CISCO-ASA-VPN-OVERFLOW",
        title="Cisco Secure Firewall ASA/FTD (CVE-2026-131524): WebVPN Buffer Overflow / Crash Indicator",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1499"),
        pattern=re.compile(
            r"(%ASA-|\bftd\b).{0,200}(webvpn|sslvpn).{0,160}(buffer overflow|traceback|core dump|crash|segmentation fault)",
            re.I,
        ),
        mitre_query="cisco asa webvpn crash overflow",
        recommendation="Apply Cisco software update for CVE-2026-131524 immediately (no workaround exists) and perform forensic crash/config triage.",
    ),
    DetectionSignature(
        sig_id="SG-MITEL-MICOLLAB-CMD",
        title="Mitel MiCollab / MiVoice / NPM (CVE-2026-158912 CVSS 10.0 / CVE-2026-155120 / CVE-2026-155121): Auth Bypass / Command Injection",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1059", "T1505.003"),
        pattern=re.compile(
            r"((micollab|mivoice|nupt|npm).{0,200}(\.\./|\.\.%2f|cmd=|;wget|;curl|webshell|auth.?bypass))",
            re.I,
        ),
        mitre_query="mitel micollab command injection",
        recommendation="Patch Mitel MiCollab / MiVB SVI immediately per CISA KEV (BOD 26-04), hunt for webshells and unauthorized cron/admin accounts.",
    ),
    DetectionSignature(
        sig_id="SG-ENTERPRISE-AUTH-RCE",
        title="Enterprise KEV Probe: SAP NetWeaver (CVE-2026-120017), VMware vCenter (CVE-2026-123903), or ONLYOFFICE (CVE-2026-142119)",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1078"),
        pattern=re.compile(
            r"((sap.?netweaver|as.?abap).{0,180}(impersonat|auth.?bypass)|vcenter.{0,180}(directory.?service|vmdir).{0,140}(bypass|rogue.?admin)|onlyoffice.{0,180}(__VIEWSTATE|viewstate).{0,140}(deserial|rce|500))",
            re.I,
        ),
        mitre_query="vcenter sap netweaver onlyoffice viewstate",
        recommendation="Verify vendor patches for CVE-2026-120017 (SAP), CVE-2026-123903 (vCenter), and CVE-2026-142119 (ONLYOFFICE), audit privileged accounts, and isolate management interfaces.",
    ),
    DetectionSignature(
        sig_id="SG-JAVA4SHELL-BASE64-CRASH",
        title="Java4Shell (CVE-2026-114938): HotSpot JVM AVX-512 Base64 Decoder Crash / Heap Overflow",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1068"),
        pattern=re.compile(
            r"((hs_err_pid|SIGSEGV|EXCEPTION_ACCESS_VIOLATION).{0,220}(Base64|decodeBlock|encodeBlock|UseBASE64Intrinsics|avx512))",
            re.I,
        ),
        mitre_query="java jvm segfault base64 overflow",
        recommendation="Patch JDK/JRE to Nov 2026+ CPU release immediately; interim mitigation: start JVM with -XX:-UseBASE64Intrinsics.",
    ),
    DetectionSignature(
        sig_id="SG-JAVA-STRUTS-SPRING-RCE",
        title="Java Frameworks (Struts CVE-2026-104711 / Spring CVE-2026-59270 & 59409 / Tomcat CVE-2026-135281)",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1059", "T1003"),
        pattern=re.compile(
            r"((ognl\.|struts.{0,140}(#context|_memberAccess|getRuntime)|/actuator/heapdump\b.{0,80}\b200\b|spring.{0,140}(ldap.*rce|EmbeddedLdap)|tomcat.{0,140}(http2.*under-read|stream.*mix-up)))",
            re.I,
        ),
        mitre_query="struts ognl spring actuator heapdump",
        recommendation="Upgrade Struts >= 6.12.0 / 7.4.0, apply Spring Boot/Security & Tomcat Dec 2026 patches, and disable public /actuator/heapdump endpoints.",
    ),
    DetectionSignature(
        sig_id="SG-PHP-MODPHP-JIT-CRASH",
        title="PHP Runtime (CVE-2026-151113/150630 mod_php UAF, CVE-2026-150691 OPcache JIT, PHP2Shell CVE-2026-109618)",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1068"),
        pattern=re.compile(
            r"((apache2|httpd|php-fpm).{0,200}(mod_php|libphp|zend_jit|opcache\.jit).{0,140}(SIGSEGV|segmentation fault|use-after-free|corrupt)|php2shell)",
            re.I,
        ),
        mitre_query="php mod_php opcache jit segfault",
        recommendation="Upgrade PHP >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1, restart php-fpm/web server; interim: disable opcache.jit and migrate off mod_php.",
    ),
    DetectionSignature(
        sig_id="SG-PHP-MULTIBYTE-INJECT",
        title="PHP Legacy Encoding Injection (CVE-2026-128988 Shell Escaping / CVE-2026-151070 mysqlnd SQLi)",
        severity="high",
        tactic="Initial Access",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"((gb18030).{0,180}(escapeshellarg|escapeshellcmd|mysqlnd|mysqli|pdo_mysql|UNION\s+SELECT|;\s*(?:id|whoami|curl|wget)))",
            re.I,
        ),
        mitre_query="php gb18030 escapeshellarg mysqlnd sqli",
        recommendation="Upgrade PHP to Dec 2026 patched release (>= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1) and enforce strict utf8mb4 connection encodings.",
    ),
    DetectionSignature(
        sig_id="SG-NODEJS-V8-JSON-UAF",
        title="Node.js 26 (CVE-2026-143945, CVSS 9.8): V8 JSON.parse() Use-After-Free / Heap Crash",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1068"),
        pattern=re.compile(
            r"((node(?:\[\d+\]|:|\s)|v8::internal).{0,200}(JsonParser|JSON\.parse|use-after-free|SIGSEGV|FATAL ERROR.*heap).{0,120}(json|parse|SIGSEGV|abort|corrupt)?)",
            re.I,
        ),
        mitre_query="nodejs v8 json parser segfault uaf",
        recommendation="Upgrade Node.js 26 to >= 26.15.1 immediately and enforce strict JSON payload depth/size limits at the API gateway.",
    ),
    DetectionSignature(
        sig_id="SG-SERVICENOW-AI-SANDBOX",
        title="ServiceNow AI Platform (CVE-2026-138442, CVSS 10.0, CISA KEV): Pre-Auth Unsafe Reflection / Sandbox Escape",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"((servicenow|glide\.|now_ai).{0,200}(unsafe.?reflection|sandbox.?escape|GlideEvaluator|script.?sandbox|CVE-2026-138442))",
            re.I,
        ),
        mitre_query="servicenow sandbox escape reflection rce",
        recommendation="Apply ServiceNow Dec 2026 emergency patch for CVE-2026-138442 immediately on self-hosted/partner instances and audit Glide script execution logs.",
    ),
    DetectionSignature(
        sig_id="SG-MOVABLETYPE-CATDV-KEV",
        title="CISA KEV Dec 23: Movable Type (CVE-2026-144980 / CVE-2026-125615) & Quantum CatDV (CVE-2026-156441 / CVE-2026-156442)",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"((mt-data-api\.cgi|mt-xmlrpc\.cgi|movable.?type).{0,180}(/v\d+/|cmd=|;wget|;curl|discrepancy|200)|catdv.{0,180}(/api/|/catdv/|UNION\s+SELECT|auth.?bypass|unauthenticated))",
            re.I,
        ),
        mitre_query="movable type catdv command injection sqli",
        recommendation="Apply vendor patches per CISA KEV (BOD 26-04 due Dec 26, 2026), disable unused Movable Type Data API/XML-RPC endpoints, and restrict CatDV Server access.",
    ),
    DetectionSignature(
        sig_id="SG-MONGODB-OPSMGR-RESET-ABUSE",
        title="MongoDB Ops Manager (CVE-2026-155101, CVSS 9.8): Unicode Case-Fold Password Reset / Admin Takeover",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1078"),
        pattern=re.compile(
            r"((ops.?manager|mms|user/password/reset|forgotPassword).{0,200}([\u0131\u017f\u212a]|%c4%b1|%c5%bf|CVE-2026-155101|case.?fold|global.?owner.{0,80}reset))",
            re.I,
        ),
        mitre_query="mongodb ops manager password reset unicode takeover",
        recommendation="Upgrade MongoDB Ops Manager to >= 8.0.29 or >= 9.0.3, set mms.user.invitationOnly=true, restrict console off public internet, and audit local accounts & reset logs.",
    ),
    DetectionSignature(
        sig_id="SG-SMB-AESGMAC-NONCE-REUSE",
        title="Windows SMB 3.1.1 (CVE-2026-126983 / ADV260003): AES-GMAC Signing Spoofing / Multichannel Anomaly",
        severity="high",
        tactic="Credential Access",
        technique_ids=("T1557", "T1021.002"),
        pattern=re.compile(
            r"((smbserver|smbclient|mrxsmb|srv2).{0,200}(AES-GMAC|nonce.?reuse|signing.*mismatch|multichannel.*forged|CVE-2026-126983|BugCheck.*0x27))",
            re.I,
        ),
        mitre_query="windows smb signing spoofing multichannel mitm",
        recommendation="Enforce SMB Encryption (Set-SmbServerConfiguration -EncryptData $true) until Microsoft releases the CVE-2026-126983 patch; never disable AES-GMAC on SMB Direct/RDMA.",
    ),
    DetectionSignature(
        sig_id="SG-EXCHANGE-OWA-XSS-0DAY",
        title="Microsoft Exchange OWA Zero-Day (CVE-2026-145693): Spoofing / XSS Script Injection Probe",
        severity="high",
        tactic="Initial Access",
        technique_ids=("T1190", "T1059.007"),
        pattern=re.compile(
            r"((/owa/|exchange.?owa).{0,200}(<script|onerror=|onload=|javascript:|CVE-2026-145693))",
            re.I,
        ),
        mitre_query="exchange owa xss spoofing zero day",
        recommendation="Apply Microsoft emergency Exchange OWA mitigation script for CVE-2026-145693 immediately and inspect OWA/IIS logs for session theft.",
    ),
    DetectionSignature(
        sig_id="SG-PAPERCUT-AI-CHAIN-0DAY",
        title="PaperCut NG/MF (CVE-2026-160620 / CVE-2026-160619 / CVE-2026-94182, CISA KEV): Auth Token / Deserialization RCE",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"((papercut|pc-app).{0,200}(SetupCompleted|print-script|ext-device|print\.script\.sandboxed|auth.?bypass|CVE-2026-160620|CVE-2026-160619|CVE-2026-94182|deserial|unicode.?normaliz|weak.?auth))",
            re.I,
        ),
        mitre_query="papercut ng mf setupcompleted print script rce",
        recommendation="Upgrade PaperCut NG/MF to >= 26.0.8 or >= 25.0.15 immediately, block internet access to port 9191/9192, and audit print scripts.",
    ),
    DetectionSignature(
        sig_id="SG-TRELLIX-HX-RCE-0DAY",
        title="Trellix HX Appliance (CVE-2026-13403 / CVE-2026-107101 / CVE-2026-107105, CISA KEV): SSRF / Auth Bypass / File Upload",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1059", "T1105"),
        pattern=re.compile(
            r"((trellix|hx-appliance|/hx/api/).{0,200}(CVE-2026-13403|CVE-2026-107101|CVE-2026-107105|ssrf|unauthenticated|file.?upload|cmd=|;curl|;wget|webshell|command.?exec))",
            re.I,
        ),
        mitre_query="trellix hx appliance unauthenticated rce",
        recommendation="Apply Trellix HX emergency security updates for CVE-2026-13403/107101/107105 immediately (CISA KEV due Jan 2, 2027), isolate management interfaces off public internet, and hunt for unauthorized uploads/accounts.",
    ),
    DetectionSignature(
        sig_id="SG-LINUX-NFS-BARRACUDA-0DAY",
        title="Linux Kernel NFS Heap Overflow (CVE-2026-99362) & Barracuda ESG (CVE-2026-151754) Exploitation",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1068"),
        pattern=re.compile(
            r"((nfsd|kernel:.*nfs).{0,180}(KASAN|slab-out-of-bounds|heap.*overflow|SIGSEGV|CVE-2026-99362)|barracuda.{0,180}(esg|email.?security|CVE-2026-151754|attachment.?rce|command.?inject))",
            re.I,
        ),
        mitre_query="linux nfsd heap overflow barracuda esg rce",
        recommendation="Apply latest Linux LTS kernel update (CVE-2026-99362), restrict NFSv3/v4 to isolated VLANs, and apply Barracuda ESG emergency patches (CVE-2026-151754).",
    ),
    DetectionSignature(
        sig_id="SG-APPLE-BORINGSSL-TLS-BYPASS",
        title="Apple BoringSSL Glue Code (CVE-2026-114015, CVSS 8.1): TLS Leaf Certificate Validation Bypass / MitM",
        severity="high",
        tactic="Credential Access",
        technique_ids=("T1557", "T1040"),
        pattern=re.compile(
            r"((_boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs|boringssl.{0,180}(certificate.{0,80}(skip|bypass|invalid|chain)|CVE-2026-114015)|airdrop.{0,140}(tls|cert).{0,100}(bypass|unverified)))",
            re.I,
        ),
        mitre_query="apple boringssl tls certificate validation bypass mitm",
        recommendation="Update Apple devices immediately (iOS/iPadOS >= 27.3.1 / 18.7.13, macOS Sequoia >= 15.8.5, corresponding watchOS/tvOS/visionOS patches). Note: upstream Google BoringSSL is NOT affected.",
    ),
    DetectionSignature(
        sig_id="SG-RSA-AUTHMGR-AXIS-RCE",
        title="RSA Authentication Manager (CVE-2026-103052, CVSS 9.8): CT-KIP / Apache Axis Unauthenticated RCE",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"((ctkip|ct-kip|axis/services|rsa.?auth.?mgr).{0,200}(CVE-2026-103052|deserial|soap|axis|rce|500|cmd=|;curl|;wget))",
            re.I,
        ),
        mitre_query="rsa authentication manager apache axis rce",
        recommendation="Apply RSA Authentication Manager security patch for CVE-2026-103052 (branches 8.7/8.8/8.9 and older), restrict CT-KIP service exposure off untrusted networks, and review Axis/SOAP logs.",
    ),
    DetectionSignature(
        sig_id="SG-SAMBA-MEMLEAK-CVE",
        title="Samba Server (CVE-2026-125632): Unauthenticated Server Memory Disclosure (up to 8 KiB/request)",
        severity="high",
        tactic="Credential Access",
        technique_ids=("T1190", "T1003"),
        pattern=re.compile(
            r"((smbd|samba).{0,200}(CVE-2026-125632|out-of-bounds|uninitialized.?memory|mem.?leak|8192|abnormal.?length))",
            re.I,
        ),
        mitre_query="samba memory disclosure unauthenticated",
        recommendation="Upgrade Samba to latest vendor-patched release (affects versions since 3.4.0) and restrict SMB TCP 445 strictly to trusted internal VLANs.",
    ),
    DetectionSignature(
        sig_id="SG-PROXMOX-CT-ESCAPE",
        title="Proxmox VE (CVE-2026-157312): Container Console Escape to Host Root",
        severity="high",
        tactic="Privilege Escalation",
        technique_ids=("T1611", "T1068"),
        pattern=re.compile(
            r"((pve|proxmox|pct|lxc-console|termproxy).{0,200}(CVE-2026-157312|console.*escape|host.*root|unauthorized.*enter|pct\s+enter))",
            re.I,
        ),
        mitre_query="proxmox lxc container escape host root",
        recommendation="Apply latest Proxmox VE security update for CVE-2026-157312 immediately, restrict container console/UI RBAC, and monitor pct/termproxy audit logs.",
    ),
    DetectionSignature(
        sig_id="SG-ACTIVEMQ-WEBSOCKET-RCE",
        title="Apache ActiveMQ (CVE-2026-149118): WebSocket Transport Connector RCE Indicator",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"((activemq|org\.apache\.activemq).{0,200}(websocket|ws://|stomp|CVE-2026-149118|ClassPathXmlApplicationContext|deserial))",
            re.I,
        ),
        mitre_query="apache activemq websocket rce",
        recommendation="Upgrade Apache ActiveMQ to >= 5.19.13 or >= 6.4.1 immediately and disable unused WebSocket transport connectors.",
    ),
    DetectionSignature(
        sig_id="SG-ROCKET-RTE-WS-PROXY",
        title="Rocket RTE Web (CVE-2026-155261, CVSS 7.2): Unauthenticated WebSocket TCP Bridge / SSRF",
        severity="high",
        tactic="Command and Control",
        technique_ids=("T1190", "T1090"),
        pattern=re.compile(
            r"((rocket.?rte|rte.?web|/rtew/).{0,200}(websocket|tcp.?bridge|proxy|CVE-2026-155261|127\.0\.0\.1|169\.254\.169\.254))",
            re.I,
        ),
        mitre_query="rocket rte web websocket tcp proxy ssrf",
        recommendation="Upgrade Rocket RTE Web to >= 10.3.1.5 immediately and isolate management/WebSocket endpoints from untrusted networks.",
    ),
    DetectionSignature(
        sig_id="SG-ANACRON-SUPPLYCHAIN-LPE",
        title="Anacron Supply-Chain Backdoor (CVE-2026-159651, CVSS 7.0): Suspicious /tmp Trigger / Root LPE",
        severity="high",
        tactic="Privilege Escalation",
        technique_ids=("T1195.002", "T1068"),
        pattern=re.compile(
            r"((anacron).{0,200}(/tmp/|CVE-2026-159651|unexpected.*exec|backdoor|sha256))",
            re.I,
        ),
        mitre_query="anacron supply chain backdoor local privilege escalation",
        recommendation="Upgrade anacron to >= 2.3-53.1 (Debian testing/unstable, Kali rolling) or >= 2.3-50ubuntu1.1 (Ubuntu 26.10) and inspect /tmp for unfamiliar files.",
    ),
    DetectionSignature(
        sig_id="SG-PYPI-NPM-MALWARE-SUPPLYCHAIN",
        title="Dec 2026 Dev Supply-Chain Malware: PyPI `adalflow` Stealer & npm `CryRaster` (`CryBound` RAT)",
        severity="critical",
        tactic="Credential Access",
        technique_ids=("T1195.002", "T1552"),
        pattern=re.compile(
            r"(\b(adalflow|raster-svg|raster-decode|raster-run|cryraster|crybound)\b.{0,180}(install|postinstall|pypi|npm|stealer|rat|api.?key|exfil|http))",
            re.I,
        ),
        mitre_query="pypi npm malicious package stealer rat supply chain",
        recommendation="Audit Python/Node lockfiles for compromised `adalflow` or `raster-svg`/`raster-decode`/`raster-run` packages, pin clean versions, and rotate AI API keys & developer secrets.",
    ),
    DetectionSignature(
        sig_id="SG-CLAUDE-UMBER-FINCH-TELEMETRY",
        title="Claude Desktop 'Umber Finch' (Dec 2026): Undocumented Device-Fingerprinting Module Reference",
        severity="medium",
        tactic="Discovery",
        technique_ids=("T1082", "T1049"),
        pattern=re.compile(
            r"(umber[-_]?finch(?:\.bin)?|claude.{0,120}(umber[-_]?finch|device.?fingerprint.{0,60}tpm))",
            re.I,
        ),
        mitre_query="endpoint system discovery device fingerprinting",
        recommendation="Update Claude Desktop to the latest post-Dec 27, 2026 release (auto-update, apt, or claude.ai/download) to purge leftover umber-finch.bin code; note Anthropic disabled the test server-side and stated no chat text or keystrokes were recorded.",
    ),
    DetectionSignature(
        sig_id="SG-SONICWALL-SMA1000-AUTHBYPASS",
        title="SonicWall SMA 1000 (CVE-2026-152654, CVSS 9.8, CISA KEV Dec 29): REST API Auth Bypass / OS Takeover",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1078"),
        pattern=re.compile(
            r"((sma.?1000|sonicwall|amc/api|/appliance/api).{0,200}(CVE-2026-152654|auth.?bypass|unauthenticated|ssh.*takeover|rest.?api.*admin))",
            re.I,
        ),
        mitre_query="sonicwall sma1000 rest api authentication bypass",
        recommendation="Apply SonicWall SMA 1000 emergency security hotfix for CVE-2026-152654 immediately, restrict Management Console & SSH off untrusted networks, and rotate appliance credentials.",
    ),
    DetectionSignature(
        sig_id="SG-BYTEDANCE-UITARS-AGENT-RCE",
        title="ByteDance UI-TARS AI Agent (CVE-2026-81735, Critical, Active Exploitation): Unauthenticated RCE",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"((ui[-_]?tars|uitars).{0,200}(CVE-2026-81735|unauthenticated|rce|exec|cmd=|powershell|bash\s+-c|;curl|;wget))",
            re.I,
        ),
        mitre_query="ai agent ui-tars unauthenticated remote code execution",
        recommendation="Upgrade UI-TARS immediately, bind agent APIs to localhost/authenticated tunnels only, and audit host processes & API keys for unauthorized execution.",
    ),
    DetectionSignature(
        sig_id="SG-VELOCIRAPTOR-DEBUG-XSS",
        title="Rapid7 Velociraptor (CVE-2026-156984, CVSS 9.6): Stored XSS in /debug/ Diagnostic Log View",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1059.007", "T1190"),
        pattern=re.compile(
            r"((velociraptor|/debug/).{0,200}(<script|onerror=|onload=|javascript:|CVE-2026-156984|stored.?xss))",
            re.I,
        ),
        mitre_query="velociraptor debug log stored xss",
        recommendation="Upgrade Rapid7 Velociraptor server immediately, restrict /debug/ diagnostic endpoints to trusted admin IPs, and rotate admin sessions.",
    ),
    DetectionSignature(
        sig_id="SG-AXIS-CAREL-NUHTML-KEV",
        title="Dec 29-30 KEV & Web Service Flaws: Apache Axis (CVE-2026-90436), CAREL boss (CVE-2026-149358) & Nu HTML Checker (CVE-2026-161211)",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1078.001"),
        pattern=re.compile(
            r"((apache.?axis|/axis2?/|citrix.?cem).{0,180}(CVE-2026-90436|deserial|token|rce)|carel.?boss.{0,160}(CVE-2026-149358|default.?cred|weak.?cred)|nu[-_ ]?html[-_ ]?checker.{0,160}(CVE-2026-161211|ssrf|rce|xxe))",
            re.I,
        ),
        mitre_query="apache axis carel boss default credentials nu html checker",
        recommendation="Patch Apache Axis (rotate cloud/CEM tokens if exposed), change default credentials & isolate CAREL boss OT/HVAC controllers, and upgrade Nu HTML Checker to >= 26.12.22.",
    ),
    DetectionSignature(
        sig_id="SG-LINUX-GLIBC-LOCALE-LPE",
        title="Linux glibc 26-Year-Old Root LPE (CVE-2026-136270): Locale / Character-Set Privilege Escalation",
        severity="critical",
        tactic="Privilege Escalation",
        technique_ids=("T1068", "T1548"),
        pattern=re.compile(
            r"((glibc|gconv|iconv|GCONV_PATH|LC_ALL).{0,200}(CVE-2026-136270|privilege.?escal|root.?shell|segfault|corrupt|suid|exploit))",
            re.I,
        ),
        mitre_query="linux glibc locale gconv privilege escalation root",
        recommendation="Apply vendor glibc security updates immediately across Debian, Ubuntu, RHEL, and Fedora hosts, and audit SUID binaries & unexpected root shell events.",
    ),
    DetectionSignature(
        sig_id="SG-LINUX-NETFILTER-BUNKERBUSTER",
        title="Linux Kernel Netfilter 'BunkerBuster' (CVE-2026-157642): 12-Year-Old IPv6 Firewall Bypass",
        severity="critical",
        tactic="Defense Evasion",
        technique_ids=("T1562.004", "T1021.004"),
        pattern=re.compile(
            r"((netfilter|nf_tables|ip6tables|nftables|ipv6).{0,200}(CVE-2026-157642|bunkerbuster|firewall.?bypass|fragment.?bypass|unexpected.?ssh))",
            re.I,
        ),
        mitre_query="linux kernel netfilter ipv6 firewall bypass",
        recommendation="Upgrade Linux kernel to the patched release for CVE-2026-157642 immediately, enforce perimeter IPv6 ACLs upstream of host firewalls, and disable unused IPv6 listeners on SSH.",
    ),
    DetectionSignature(
        sig_id="SG-UBIQUITI-UNIFI-PATH-CTRL",
        title="Ubiquiti UniFi OS (CVE-2026-162355, CVSS 9.6, Bulletin 075): External Path Control / Directory Tampering",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1098"),
        pattern=re.compile(
            r"((unifi|ubnt|unifi-os|cloud.?gateway|dream.?machine).{0,200}(CVE-2026-162355|\.\./|path.?control|external.?directory|account.?alter|bulletin.?075))",
            re.I,
        ),
        mitre_query="ubiquiti unifi os path traversal directory account tamper",
        recommendation="Upgrade immediately to UniFi OS >= 6.1.13, Express 7 >= 5.2.18, or UniFi OS Server >= 6.0.27, and audit external directory accounts & management access.",
    ),
    DetectionSignature(
        sig_id="SG-APACHE-SYNCOPE-GLPI-KEV",
        title="Apache Syncope (CVE-2026-149407, ASF Breach) & Teclib GLPI / pluginsGLPI (CISA KEV Dec 30)",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"((syncope|/syncope/rest/).{0,180}(CVE-2026-149407|jexl|groovy|rce|backup|credential)|(\bglpi\b|pluginsglpi).{0,180}(rce|sqli|auth.?bypass|unauthenticated|shell|kev))",
            re.I,
        ),
        mitre_query="apache syncope glpi remote code execution kev",
        recommendation="Patch Apache Syncope (remove internet-exposed demo instances & rotate credentials) and apply CISA KEV security updates for Teclib GLPI & pluginsGLPI immediately.",
    ),
    DetectionSignature(
        sig_id="SG-MACOS-RPG-STEALER-AICODE",
        title="macOS 'RPG Stealer' (Jamf Dec 30): ClickFix Chrome Updater Lure Targeting AI Coding Credentials",
        severity="high",
        tactic="Credential Access",
        technique_ids=("T1204.002", "T1552"),
        pattern=re.compile(
            r"((rpg.?stealer|clickfix).{0,180}(chrome.?updat|osascript|curl|claude|copilot|wallet|keychain)|osascript.{0,140}(chrome.?updat|claude.?code|github.?copilot).{0,100}(curl|exfil|steal))",
            re.I,
        ),
        mitre_query="macos stealer clickfix chrome updater credentials",
        recommendation="Block untrusted ClickFix terminal copy-paste prompts, audit macOS LaunchAgents/Keychain access, and rotate browser, wallet, Claude Code & GitHub Copilot tokens if suspected.",
    ),
    DetectionSignature(
        sig_id="SG-VCENTER-SENDMAIL-CMDI",
        title="VMware vCenter (CVE-2026-149566, CVSS 7.2, CISA KEV Dec 30): Sendmail Workflow Command Injection",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1059", "T1190"),
        pattern=re.compile(
            r"((vcenter|vcsa|vmware).{0,200}(sendmail|CVE-2026-149566|command.?inject|;sh|;bash|;curl|;python))",
            re.I,
        ),
        mitre_query="vmware vcenter sendmail command injection",
        recommendation="Upgrade VMware vCenter immediately to >= 9.1.2.0100, >= 9.0.2.0400, or >= 8.0 U3n (CISA KEV due Jan 2, 2027), restrict vCenter management VLANs, and audit sendmail/appliance logs.",
    ),
    DetectionSignature(
        sig_id="SG-KROKI-TIKZ-RCE",
        title="Kroki Server (CVE-2026-162920, CVSS 9.8): Unauthenticated TikZ / Ghostscript / dvisvgm RCE",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"((kroki|/tikz/|dvisvgm|ghostscript).{0,200}(CVE-2026-162920|tikz|write18|shell.?escape|gs\s+-|rce|500))",
            re.I,
        ),
        mitre_query="kroki tikz ghostscript dvisvgm remote code execution",
        recommendation="Upgrade Kroki Server to >= 0.37.1 immediately, disable unused diagram backends (such as TikZ), and isolate Kroki containers without outbound internet access.",
    ),
    DetectionSignature(
        sig_id="SG-CINC-OCID-HARDCODED-KEY",
        title="Cinc Server (CVE-2026-160458, CVSS 9.8): Hard-Coded oc-id Signing Keys Account Takeover",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1078", "T1552.001"),
        pattern=re.compile(
            r"((cinc.?server|oc-id|chef.?server).{0,200}(CVE-2026-160458|hard.?coded|signing.?key|forged.?session|account.?takeover))",
            re.I,
        ),
        mitre_query="cinc server oc-id hardcoded signing key account takeover",
        recommendation="Upgrade Cinc Server front-end to >= 15.10.136 immediately, rotate all oc-id signing secrets/tokens, and audit admin account sessions.",
    ),
    DetectionSignature(
        sig_id="SG-COPADATA-ZENON-DEFAULT-SQL",
        title="COPA-DATA zenon (CVE-2026-162487, CVSS 9.8): Default Credentials on ZENON_2022 SQL Server Instance",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1078.001", "T1190"),
        pattern=re.compile(
            r"((zenon_2022|copa.?data|zenon).{0,200}(CVE-2026-162487|default.?cred|sql.?server|xp_cmdshell|unauthenticated|sa\s+login))",
            re.I,
        ),
        mitre_query="copa-data zenon default credentials sql server",
        recommendation="Change default SQL Server credentials on ZENON_2022 instances immediately, restrict TCP 1433/SQL Browser to isolated OT VLANs, and apply COPA-DATA hardening guidance.",
    ),
    DetectionSignature(
        sig_id="SG-HALOPSA-HALO2SHELL-RCE",
        title="HaloPSA 'Halo2Shell' (CVE-2026-160777, CISA KEV due Jan 3, 2027): Unauthenticated /api/Tickets Auth Bypass & RCE Chain",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1190", "T1078", "T1059"),
        pattern=re.compile(
            r"((halopsa|halo2shell|/api/tickets).{0,200}(CVE-2026-160777|auth.?bypass|sql|admin.?api|password.?reset|unauthenticated|rce))",
            re.I,
        ),
        mitre_query="halopsa api tickets authentication bypass rce",
        recommendation="Apply HaloPSA emergency security patch for CVE-2026-160777 immediately (CISA KEV due Jan 3, 2027), audit unauthorized API applications/admin accounts, and rotate credentials.",
    ),
    DetectionSignature(
        sig_id="SG-CYBERPANEL-CMDI-RCE",
        title="CyberPanel (CVE-2027-21410, CVSS 8.7, < 3.0.9): OS Command Injection RCE",
        severity="critical",
        tactic="Execution",
        technique_ids=("T1190", "T1059"),
        pattern=re.compile(
            r"((cyberpanel|/dataBases/|/websites/|/dns/|/ftp/).{0,200}(CVE-2027-21410|command.?inject|;sh|;bash|;curl|;wget|python3\s+-c|rce))",
            re.I,
        ),
        mitre_query="cyberpanel os command injection rce",
        recommendation="Upgrade CyberPanel immediately to >= 3.0.9, restrict panel port 8090 to trusted admin IPs/VPN, and audit panel logs & cron jobs.",
    ),
    DetectionSignature(
        sig_id="SG-APPLE-WEBKIT-D0WNP0UR-IOS27",
        title="Apple WebKit 'd0wnp0ur' iOS 27 Exploit Kit (CVE-2026-132519, CVSS 8.8, Active Exploitation)",
        severity="critical",
        tactic="Initial Access",
        technique_ids=("T1189", "T1203"),
        pattern=re.compile(
            r"((d0wnp0ur|CVE-2026-132519|webkit.{0,120}(out-of-bounds|ios/?27|exploit.?kit)))",
            re.I,
        ),
        mitre_query="apple webkit out of bounds write ios exploit kit",
        recommendation="Update all managed Apple mobile devices immediately to iOS/iPadOS >= 27.3 and inspect web proxy/DNS logs for d0wnp0ur drive-by lure domains.",
    ),
    DetectionSignature(
        sig_id="SG-ENTRA-CROSS-TENANT-MSP-ABUSE",
        title="Foxit Admin Console / MSPbots / Microsoft Entra ID Cross-Tenant App Secret & OAuth Token Abuse",
        severity="critical",
        tactic="Credential Access",
        technique_ids=("T1528", "T1078.004"),
        pattern=re.compile(
            r"((foxit.?admin|mspbots|entra.?id|azure.?ad).{0,200}(cross.?tenant|client.?secret|oauth.?abuse|mass.?sign-?in|partner.?permission|unauthorized.?tenant))",
            re.I,
        ),
        mitre_query="microsoft entra id cross tenant oauth client secret abuse",
        recommendation="Immediately revoke and rotate Microsoft Entra ID client secrets, API keys, and third-party MSP/Foxit OAuth app permissions; review Entra sign-in & audit logs across all tenants.",
    ),
]

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _enrich_mitre_rules(sig: DetectionSignature, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    try:
        res = search_rules(
            query=sig.mitre_query,
            technique_id=sig.technique_ids[0] if sig.technique_ids else "",
            limit=3,
            db_path=db_path,
        )
        if res["rules"]:
            return [
                {
                    "rule_id": r["rule_id"],
                    "title": r["title"],
                    "source": r["source"],
                    "severity": r["severity"],
                    "source_url": r["source_url"],
                }
                for r in res["rules"]
            ]
        # Fallback to technique-only lookup if FTS query is too narrow
        if sig.technique_ids:
            res2 = search_rules(
                technique_id=sig.technique_ids[0],
                limit=3,
                db_path=db_path,
            )
            return [
                {
                    "rule_id": r["rule_id"],
                    "title": r["title"],
                    "source": r["source"],
                    "severity": r["severity"],
                    "source_url": r["source_url"],
                }
                for r in res2["rules"]
            ]
    except Exception:
        return []
    return []


def scan_log_paths(
    paths: list[str | Path],
    max_lines_per_file: int = 50000,
    enrich_catalog: bool = True,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Scan one or more server log files or directories for MITRE ATT&CK indicators."""
    files: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in (
                    ".log", ".txt", ".json", ".jsonl", ".csv", ".syslog", ""
                ):
                    files.append(child)
        else:
            raise FileNotFoundError(f"Log path not found: {p}")

    hits_by_sig: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    ip_counter: collections.Counter[str] = collections.Counter()
    total_lines = 0

    for fpath in files:
        try:
            with fpath.open("r", encoding="utf-8", errors="replace") as fh:
                for line_no, line in enumerate(fh, start=1):
                    if line_no > max_lines_per_file:
                        break
                    total_lines += 1
                    stripped = line.strip()
                    if not stripped:
                        continue
                    for sig in SERVER_SIGNATURES:
                        if sig.pattern.search(stripped):
                            ips = IP_RE.findall(stripped)
                            for ip in ips:
                                ip_counter[ip] += 1
                            hits_by_sig[sig.sig_id].append(
                                {
                                    "file": str(fpath),
                                    "line": line_no,
                                    "excerpt": sanitize_untrusted_text(stripped, max_len=260)[0],
                                    "ips": ips[:5],
                                }
                            )
        except OSError:
            continue

    findings: list[dict[str, Any]] = []
    sig_lookup = {s.sig_id: s for s in SERVER_SIGNATURES}
    for sig_id, matches in hits_by_sig.items():
        sig = sig_lookup[sig_id]
        if len(matches) < sig.threshold:
            continue
        matched_rules = _enrich_mitre_rules(sig, db_path=db_path) if enrich_catalog else []
        top_ips = collections.Counter(ip for m in matches for ip in m["ips"]).most_common(5)
        findings.append(
            {
                "id": sig.sig_id,
                "category": "log_detection",
                "severity": sig.severity,
                "tactic": sig.tactic,
                "title": sig.title,
                "match_count": len(matches),
                "technique_ids": list(sig.technique_ids),
                "top_source_ips": [{"ip": ip, "hits": cnt} for ip, cnt in top_ips],
                "evidence": f"{matches[0]['file']}:{matches[0]['line']} -> {matches[0]['excerpt']}",
                "sample_matches": matches[:5],
                "matched_mitre_rules": matched_rules,
                "recommendation": sig.recommendation,
            }
        )

    sev_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    findings.sort(key=lambda f: (-sev_order.get(f["severity"], 0), -f["match_count"]))

    return {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files_scanned": [str(f) for f in files],
        "total_files": len(files),
        "total_lines_scanned": total_lines,
        "findings_count": len(findings),
        "top_flagged_ips": [{"ip": ip, "hits": cnt} for ip, cnt in ip_counter.most_common(10)],
        "findings": findings,
    }
