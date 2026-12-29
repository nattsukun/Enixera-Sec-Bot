"""Read-only defensive host posture auditor & remote server audit script generator.

Strictly READ-ONLY: inspects local host ports, firewall state, startup/cron
persistence surfaces, and optional config directories (SSH, .env, Docker)
without modifying any system settings.
"""

from __future__ import annotations

import json
import os
import platform
import re
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

RISKY_PUBLIC_PORTS: dict[int, dict[str, Any]] = {
    21: {"service": "FTP", "severity": "high", "techniques": ["T1190", "T1021"], "advice": "Disable plaintext FTP; use SFTP over SSH with key auth."},
    22: {"service": "SSH", "severity": "medium", "techniques": ["T1021.004", "T1110.001"], "advice": "Restrict SSH by firewall/VPN/allowlist, disable root & password auth, enforce fail2ban/keys."},
    23: {"service": "Telnet", "severity": "critical", "techniques": ["T1021", "T1040"], "advice": "Disable Telnet immediately; credentials traverse plaintext."},
    135: {"service": "MSRPC", "severity": "medium", "techniques": ["T1021.002", "T1047"], "advice": "Block TCP 135 at host/edge firewall from untrusted networks."},
    445: {"service": "SMB", "severity": "high", "techniques": ["T1021.002", "T1190"], "advice": "Never expose SMB 445 publicly; restrict to internal VLAN/VPN."},
    1433: {"service": "MSSQL", "severity": "high", "techniques": ["T1190", "T1078"], "advice": "Bind MSSQL to private interface/loopback and enforce firewall rules."},
    2375: {"service": "Docker Daemon (Unencrypted)", "severity": "critical", "techniques": ["T1610", "T1611"], "advice": "Disable TCP 2375 immediately; use Unix socket or mTLS TCP 2376."},
    3306: {"service": "MySQL/MariaDB", "severity": "high", "techniques": ["T1190", "T1078"], "advice": "Bind MySQL to 127.0.0.1 or private VPC subnet only."},
    3389: {"service": "RDP", "severity": "high", "techniques": ["T1021.001", "T1110"], "advice": "Place RDP behind VPN/Zero-Trust gateway and enforce NLA + MFA."},
    5432: {"service": "PostgreSQL", "severity": "high", "techniques": ["T1190", "T1078"], "advice": "Bind PostgreSQL to localhost/private subnet; require scram-sha-256 & TLS."},
    5900: {"service": "VNC", "severity": "high", "techniques": ["T1021.005"], "advice": "Tunnel VNC over SSH/VPN; never expose 5900 directly."},
    6379: {"service": "Redis", "severity": "critical", "techniques": ["T1190", "T1059"], "advice": "Bind Redis to 127.0.0.1, enable ACL/requirepass, block 6379 externally."},
    9200: {"service": "Elasticsearch", "severity": "high", "techniques": ["T1190", "T1213"], "advice": "Bind Elasticsearch internally and enforce authentication + TLS."},
    11211: {"service": "Memcached", "severity": "high", "techniques": ["T1498", "T1213"], "advice": "Bind Memcached to 127.0.0.1 to prevent amplification & cache exposure."},
    27017: {"service": "MongoDB", "severity": "critical", "techniques": ["T1190", "T1565"], "advice": "Bind MongoDB to private interface and enforce SCRAM authentication."},
}

SUSPICIOUS_CMD_PATTERNS: list[tuple[str, re.Pattern[str], str, list[str]]] = [
    ("Encoded PowerShell", re.compile(r"powershell.*(-enc|-encodedcommand|frombase64string|iex\s*\()", re.I), "high", ["T1059.001", "T1027"]),
    ("Download-and-Execute Shell", re.compile(r"(curl|wget)\s+[^\n|]+\|\s*(ba)?sh", re.I), "critical", ["T1059.004", "T1105"]),
    ("Dev-TCP Reverse Shell", re.compile(r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", re.I), "critical", ["T1059.004", "T1071"]),
    ("Temp-Dir Execution", re.compile(r"(/tmp/|/dev/shm/|\\AppData\\Local\\Temp\\)[^\s]+\.(sh|exe|ps1|bat|elf)", re.I), "medium", ["T1059", "T1053"]),
]

NEMESIIS_PATCH_CUTOFF = "2026-12-08"
SUSPICIOUS_W3WP_CHILDREN = {
    "csc.exe",
    "vbc.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "whoami.exe",
    "certutil.exe",
    "net.exe",
    "net1.exe",
    "nltest.exe",
}


def _parse_hotfix_date(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(s[:10] if "-" in s else s.split()[0], fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        return m.group(0)
    return ""


def evaluate_nemesiis_posture(telemetry: dict[str, Any], host_label: str = "localhost") -> list[dict[str, Any]]:
    """Evaluate Windows IIS / .NET Framework posture & NemesIIS (CVE-2026-142748) IOCs (read-only)."""
    findings: list[dict[str, Any]] = []
    if not isinstance(telemetry, dict):
        return findings

    # 1. Active suspicious w3wp.exe child processes (highest priority)
    raw_children = telemetry.get("w3wp_children") or []
    suspicious_children: list[dict[str, Any]] = []
    for ch in raw_children:
        if not isinstance(ch, dict):
            continue
        pname = str(ch.get("name") or ch.get("Name") or "").strip().lower()
        if pname in SUSPICIOUS_W3WP_CHILDREN:
            suspicious_children.append(ch)
    if suspicious_children:
        sample = ", ".join(
            f"{c.get('name') or c.get('Name')} ({str(c.get('command_line') or c.get('CommandLine') or '')[:90]})"
            for c in suspicious_children[:4]
        )
        findings.append(
            {
                "id": "SG-IIS-W3WP-CHILD",
                "category": "iis_nemesiis",
                "severity": "critical",
                "title": "NemesIIS Indicator: IIS worker (w3wp.exe) spawned compiler or shell child process",
                "evidence": f"{host_label}: {sample}",
                "technique_ids": ["T1190", "T1059", "T1505.003"],
                "recommendation": "Investigate immediately for CVE-2026-142748 exploitation: isolate host, capture memory/logs, patch .NET Framework + reboot, and rotate ASP.NET machineKey secrets.",
            }
        )

    iis_status = str(telemetry.get("w3svc_status") or telemetry.get("iis_status") or "").strip()
    iis_installed = bool(telemetry.get("iis_installed")) or bool(iis_status and iis_status.lower() not in ("absent", "not_installed", "none"))
    if not iis_installed:
        return findings

    iis_running = iis_status.lower() == "running" or bool(telemetry.get("w3wp_running"))
    dotnet_v4_rel = telemetry.get("dotnet_v4_release")
    try:
        dotnet_rel_int = int(dotnet_v4_rel) if dotnet_v4_rel is not None else 0
    except (TypeError, ValueError):
        dotnet_rel_int = 0
    dotnet_v35 = bool(telemetry.get("dotnet_v35"))
    # Release >= 394802 corresponds to .NET Framework 4.6.2+ (through 4.8.1)
    classic_dotnet_present = dotnet_v35 or dotnet_rel_int >= 394802 or bool(telemetry.get("aspnet_enabled"))

    hotfixes = telemetry.get("recent_hotfixes") or telemetry.get("hotfixes") or []
    autohunt_kbs = {
        "KB5137282",  # WS2025 .NET 3.5 & 4.8.1
        "KB5137284",  # WS2022 .NET 3.5 & 4.8.1
        "KB5137287",  # WS2022 .NET 3.5 & 4.8
        "KB5137289",  # WS2019 .NET 3.5 & 4.8
        "KB5137290",  # WS2019 .NET 3.5 & 4.7.2
        "KB5137295",  # WS2016 .NET 4.8
        "KB5134786",  # WS2016 .NET 3.5 / 4.6.2-4.7.2
    }
    patched_dec2026 = False
    latest_date = ""
    for hf in hotfixes:
        if not isinstance(hf, dict):
            continue
        kb_id = str(hf.get("HotFixID") or "").strip().upper()
        dt_str = _parse_hotfix_date(hf.get("InstalledOn") or hf.get("installed_on") or hf.get("date"))
        if dt_str and dt_str > latest_date:
            latest_date = dt_str
        if kb_id in autohunt_kbs:
            patched_dec2026 = True
            continue
        desc = f"{kb_id} {hf.get('Description', '')}".lower()
        if dt_str >= NEMESIIS_PATCH_CUTOFF and (".net" in desc or "security update" in desc or "cumulative" in desc):
            patched_dec2026 = True

    # NemesIIS Autohunt persistence / hidden admin account indicators (ThaiCERT Dec 15, 2026)
    raw_admins = telemetry.get("local_admins") or []
    for adm in raw_admins:
        adm_str = adm if isinstance(adm, str) else str(adm.get("Name") or adm.get("name") or "")
        if re.search(r"(^|[\\/])nmsadm$", adm_str.strip(), re.I):
            findings.append(
                {
                    "id": "SG-IIS-AUTOHUNT-ADMIN",
                    "category": "iis_nemesiis",
                    "severity": "critical",
                    "title": "NemesIIS Autohunt IoC: Rogue local administrator account `nmsadm` detected",
                    "evidence": f"{host_label}: {adm_str.strip()}",
                    "technique_ids": ["T1136.001", "T1098"],
                    "recommendation": "Isolate host immediately, verify unauthorized admin accounts, rotate credentials & machineKey secrets, and rebuild if integrity cannot be verified.",
                }
            )
            break

    raw_tasks = telemetry.get("scheduled_tasks") or []
    for tsk in raw_tasks:
        tname = tsk if isinstance(tsk, str) else str(tsk.get("TaskName") or tsk.get("name") or "")
        if re.search(r"^(WinDefUpd|WinDefUpdBoot)$", tname.strip(), re.I):
            findings.append(
                {
                    "id": "SG-IIS-AUTOHUNT-TASK",
                    "category": "iis_nemesiis",
                    "severity": "critical",
                    "title": f"NemesIIS Autohunt IoC: Suspicious Scheduled Task `{tname.strip()}` detected",
                    "evidence": f"{host_label}: task={tname.strip()}",
                    "technique_ids": ["T1053.005"],
                    "recommendation": "Capture forensic evidence immediately, check Microsoft Defender exclusions, remove unauthorized persistence after isolation, and patch + reboot.",
                }
            )

    if classic_dotnet_present and not patched_dec2026:
        sev = "critical" if iis_running else "high"
        dotnet_desc = f".NET v4 Release={dotnet_rel_int or 'present'}" + (" + v3.5" if dotnet_v35 else "")
        findings.append(
            {
                "id": "SG-IIS-NEMESIIS-EXPOSED",
                "category": "iis_nemesiis",
                "severity": sev,
                "title": "NemesIIS (CVE-2026-142748) exposure: IIS + classic ASP.NET without verified Dec 2026+ patch",
                "evidence": f"{host_label}: W3SVC={iis_status or 'installed'}, {dotnet_desc}, latest_hotfix={latest_date or 'none_recorded'}",
                "technique_ids": ["T1190"],
                "recommendation": "Apply Dec 8, 2026 .NET Framework Security Update (WS2025: KB5137282; WS2022: KB5137284/KB5137287; WS2019: KB5137289/KB5137290; WS2016: KB5137295/KB5134786) plus Dec 10 OOB IIS update (CVE-2026-105519), then full OS reboot.",
            }
        )

    if bool(telemetry.get("pending_reboot")) and iis_running:
        findings.append(
            {
                "id": "SG-IIS-REBOOT-PENDING",
                "category": "iis_nemesiis",
                "severity": "high",
                "title": "IIS (W3SVC) running with Pending Windows Reboot (security patches inactive in memory)",
                "evidence": f"{host_label}: W3SVC running while Windows reboot pending",
                "technique_ids": ["T1190"],
                "recommendation": "Recycling IIS App Pools is insufficient for CVE-2026-142748; schedule an immediate full server reboot to flush unpatched .NET assemblies.",
            }
        )

    if iis_running and not patched_dec2026:
        findings.append(
            {
                "id": "SG-IIS-BLEED-EXPOSED",
                "category": "iis_nemesiis",
                "severity": "high",
                "title": "IIS2Bleed (CVE-2026-145705) / HTTP.sys exposure risk without Dec 2026+ Windows cumulative patch",
                "evidence": f"{host_label}: W3SVC={iis_status}, latest_hotfix={latest_date or 'none_recorded'}",
                "technique_ids": ["T1190", "T1552.001"],
                "recommendation": "Apply Dec 2026 Windows Server cumulative updates for HTTP.sys (CVE-2026-145705) & IIS access bypass (CVE-2026-105519), reboot, and rotate ASP.NET machineKey secrets.",
            }
        )

    return findings


def evaluate_nemesiis_web_config(content: str, source_label: str = "web.config") -> list[dict[str, Any]]:
    """Check ASP.NET web.config against ThaiCERT NemesIIS temporary mitigation recommendations."""
    findings: list[dict[str, Any]] = []
    if not content:
        return findings
    if re.search(r'urlLinePragmas\s*=\s*["\']true["\']', content, re.I):
        findings.append(
            {
                "id": "SG-IIS-NEMESIIS-URLLINEPRAGMAS",
                "category": "iis_nemesiis",
                "severity": "high",
                "title": "NemesIIS Mitigation Gap: `urlLinePragmas=\"true\"` enabled in web.config",
                "evidence": f"{source_label}: urlLinePragmas=\"true\"",
                "technique_ids": ["T1190"],
                "recommendation": "Set `urlLinePragmas=\"false\"` in web.config and review LinePragmas directives in .aspx/.ascx/.master files while patching CVE-2026-142748.",
            }
        )
    if re.search(r"Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*true", content, re.I):
        findings.append(
            {
                "id": "SG-IIS-NEMESIIS-LEGACY-PATH",
                "category": "iis_nemesiis",
                "severity": "medium",
                "title": "NemesIIS Mitigation Gap: Legacy path handling enabled (`UseLegacyPathHandling=true`)",
                "evidence": f"{source_label}: Switch.System.IO.UseLegacyPathHandling=true",
                "technique_ids": ["T1190"],
                "recommendation": "Set `Switch.System.IO.UseLegacyPathHandling=false` in AppContextSwitchOverrides after app testing (temporary mitigation only; patching still required).",
            }
        )
    return findings


def _parse_semver_tuple(raw: str) -> tuple[int, int, int] | None:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", str(raw or ""))
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def evaluate_package_json_cves(pkg_data: dict[str, Any], source_label: str = "package.json") -> list[dict[str, Any]]:
    """Detect vulnerable React Server Components / Next.js versions for React2Shell (CVE-2025-55182)."""
    findings: list[dict[str, Any]] = []
    if not isinstance(pkg_data, dict):
        return findings

    deps: dict[str, str] = {}
    for sec in ("dependencies", "devDependencies", "optionalDependencies"):
        block = pkg_data.get(sec)
        if isinstance(block, dict):
            for k, v in block.items():
                deps[str(k)] = str(v)

    rsc_pkgs = ("react-server-dom-webpack", "react-server-dom-parcel", "react-server-dom-turbopack")
    for pkg in rsc_pkgs:
        raw_ver = deps.get(pkg, "")
        ver = _parse_semver_tuple(raw_ver)
        if ver in ((19, 0, 0), (19, 1, 0), (19, 1, 1), (19, 2, 0)):
            findings.append(
                {
                    "id": "SG-CVE-2025-55182-REACT",
                    "category": "cve_dependency",
                    "severity": "critical",
                    "title": f"React2Shell (CVE-2025-55182): Vulnerable {pkg} ({raw_ver})",
                    "evidence": f"{source_label}: {pkg}={raw_ver}",
                    "technique_ids": ["T1190", "T1059"],
                    "recommendation": f"Upgrade {pkg} to 19.0.1 / 19.1.2 / 19.2.1 or newer immediately.",
                }
            )

    next_raw = deps.get("next", "")
    next_ver = _parse_semver_tuple(next_raw)
    next_min_safe = {
        (15, 0): (15, 0, 5),
        (15, 1): (15, 1, 9),
        (15, 2): (15, 2, 6),
        (15, 3): (15, 3, 6),
        (15, 4): (15, 4, 8),
        (15, 5): (15, 5, 7),
        (16, 0): (16, 0, 7),
    }
    if next_ver:
        min_safe = next_min_safe.get((next_ver[0], next_ver[1]))
        is_vuln_canary = next_ver[:2] == (14, 3) and "canary" in next_raw.lower()
        if (min_safe and next_ver < min_safe) or is_vuln_canary:
            findings.append(
                {
                    "id": "SG-CVE-2025-55182-NEXTJS",
                    "category": "cve_dependency",
                    "severity": "critical",
                    "title": f"React2Shell (CVE-2025-55182): Vulnerable Next.js ({next_raw})",
                    "evidence": f"{source_label}: next={next_raw}",
                    "technique_ids": ["T1190", "T1059"],
                    "recommendation": "Upgrade Next.js to >=15.0.5 / 15.1.9 / 15.2.6 / 15.3.6 / 15.4.8 / 15.5.7 / 16.0.7 immediately.",
                }
            )

    return findings


def evaluate_openssh_version_cve(
    openssh_version: str,
    sshd_config: str = "",
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Check OpenSSH banner/version string against regreSSHion (CVE-2024-6387: 8.5p1..9.7p1)."""
    findings: list[dict[str, Any]] = []
    if not openssh_version:
        return findings
    m = re.search(r"OpenSSH[_\s]+(\d+)\.(\d+)(?:p(\d+))?", openssh_version, re.I)
    if not m:
        return findings
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
    ver_num = (major, minor, patch)
    if (8, 5, 0) <= ver_num < (9, 8, 0):
        grace_zero = bool(re.search(r"^\s*LoginGraceTime\s+0\b", sshd_config or "", re.M | re.I))
        if not grace_zero:
            findings.append(
                {
                    "id": "SG-CVE-2024-6387-OPENSSH",
                    "category": "cve_exposure",
                    "severity": "high",
                    "title": f"OpenSSH regreSSHion (CVE-2024-6387) exposure range: {m.group(0)}",
                    "evidence": f"{host_label}: {openssh_version.strip()[:120]} (LoginGraceTime not set to 0)",
                    "technique_ids": ["T1190", "T1021.004"],
                    "recommendation": "Upgrade OpenSSH >= 9.8p1 (or apply vendor backport) and verify CVE-2024-6387 mitigation.",
                }
            )
    return findings


def _is_below_branch_minima(
    ver: tuple[int, ...],
    safe_map: dict[Any, tuple[int, ...]],
    min_supported_branch: Any,
) -> bool:
    """Return True if a parsed version tuple falls in an unpatched branch or legacy EOL branch."""
    if not safe_map:
        return False
    max_branch = max(safe_map.keys())
    branch = ver[: len(next(iter(safe_map.keys())))] if isinstance(next(iter(safe_map.keys())), tuple) else ver[0]
    if branch in safe_map:
        return ver < safe_map[branch]
    if branch > max_branch:
        return False
    return branch < min_supported_branch or branch not in safe_map


def evaluate_nginx_version_cve(
    nginx_version: str,
    nginx_config: str = "",
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate NGINX version against Nov 2026 NGINX2Root / HTTP/2 & resolver advisories."""
    findings: list[dict[str, Any]] = []
    if not nginx_version:
        return findings
    m = re.search(r"nginx[/\s]+(\d+)\.(\d+)\.(\d+)", nginx_version, re.I)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    safe_stable = ver[0] == 1 and ver[1] == 30 and ver >= (1, 30, 7)
    safe_mainline = ver >= (1, 31, 9)
    if safe_stable or safe_mainline:
        return findings

    http2_active = bool(re.search(r"\bhttp2\b", nginx_config or "", re.I))
    cves = (
        "CVE-2026-123007, CVE-2026-123633, CVE-2026-123634, CVE-2026-113425"
        if ver >= (1, 9, 5)
        else "CVE-2026-123634, CVE-2026-113425"
    )
    findings.append(
        {
            "id": "SG-CVE-2026-123007-NGINX",
            "category": "cve_exposure",
            "severity": "critical" if (ver >= (1, 9, 5) and http2_active) else "high",
            "title": f"NGINX2Root ({cves}) unpatched version: nginx/{ver[0]}.{ver[1]}.{ver[2]}",
            "evidence": f"{host_label}: {nginx_version.strip()[:120]} (http2_config={'enabled' if http2_active else 'unverified'})",
            "technique_ids": ["T1190", "T1068"],
            "recommendation": "Upgrade NGINX immediately to >= 1.30.7 (stable) or >= 1.31.9 (mainline); temporarily disable HTTP/2 if patching is delayed.",
        }
    )
    return findings


def evaluate_redis_version_cve(
    redis_version: str,
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate Redis server version for CVE-2026-25243 (RESTORE double-free) & CVE-2025-49844 (RediShell)."""
    findings: list[dict[str, Any]] = []
    if not redis_version:
        return findings
    m = re.search(r"(?:v=|redis_version:|redis[^0-9]{0,12})(\d+)\.(\d+)\.(\d+)", redis_version, re.I)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    safe_map = {
        (7, 2): (7, 2, 14),
        (7, 4): (7, 4, 9),
        (8, 2): (8, 2, 6),
        (8, 4): (8, 4, 3),
        (8, 6): (8, 6, 3),
    }
    if _is_below_branch_minima(ver, safe_map, (7, 2)):
        findings.append(
            {
                "id": "SG-CVE-2026-25243-REDIS",
                "category": "cve_exposure",
                "severity": "critical",
                "title": f"Redis RCE (CVE-2026-25243 / CVE-2025-49844 RediShell): Vulnerable Redis {ver[0]}.{ver[1]}.{ver[2]}",
                "evidence": f"{host_label}: {redis_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1059"],
                "recommendation": "Upgrade Redis to >= 7.2.14 / 7.4.9 / 8.2.6 / 8.4.3 / 8.6.3, bind only to private loopback/TLS, and restrict RESTORE/EVAL ACLs.",
            }
        )
    return findings


def evaluate_postgres_version_cve(
    pg_version: str,
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate PostgreSQL version against Nov 2026 critical fixes (CVE-2026-6460, CVE-2026-2005)."""
    findings: list[dict[str, Any]] = []
    if not pg_version:
        return findings
    m = re.search(r"(?:PostgreSQL\s*|postgres[^\d]{0,12})?(\d{2})\.(\d+)", pg_version, re.I)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)))
    safe_map = {
        14: (14, 25),
        15: (15, 20),
        16: (16, 16),
        17: (17, 12),
        18: (18, 7),
    }
    if _is_below_branch_minima(ver, safe_map, 14):
        findings.append(
            {
                "id": "SG-CVE-2026-6460-POSTGRES",
                "category": "cve_exposure",
                "severity": "high",
                "title": f"PostgreSQL (CVE-2026-6460 / CVE-2026-2005): Unpatched PostgreSQL {ver[0]}.{ver[1]}",
                "evidence": f"{host_label}: {pg_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1068"],
                "recommendation": "Upgrade PostgreSQL to >= 18.7 / 17.12 / 16.16 / 15.20 / 14.25 (note v14 is EOL) and restrict pgcrypto/dblink permissions.",
            }
        )
    return findings


def evaluate_k8s_version_cve(
    k8s_version: str,
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate Kubernetes version against CVE-2026-124275 (apiserver race) & CVE-2026-126533 (GC token leak)."""
    findings: list[dict[str, Any]] = []
    if not k8s_version:
        return findings
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", k8s_version)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    safe_map = {
        (1, 35): (1, 35, 12),
        (1, 36): (1, 36, 8),
        (1, 37): (1, 37, 4),
    }
    if _is_below_branch_minima(ver, safe_map, (1, 35)):
        findings.append(
            {
                "id": "SG-CVE-2026-124275-K8S",
                "category": "cve_exposure",
                "severity": "high",
                "title": f"Kubernetes Control Plane (CVE-2026-124275 / CVE-2026-126533): Unpatched v{ver[0]}.{ver[1]}.{ver[2]}",
                "evidence": f"{host_label}: {k8s_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1528"],
                "recommendation": "Upgrade Kubernetes control plane & k8s.io/client-go to >= 1.37.4 / 1.36.8 / 1.35.12 and audit CRD & ownerReference RBAC.",
            }
        )
    return findings


def evaluate_openpanel_version_cve(
    openpanel_version: str,
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate OpenPanel version for CVE-2026-156530 (CVSS 9.9 webhook JS sandbox escape, < 3.38.0)."""
    findings: list[dict[str, Any]] = []
    if not openpanel_version:
        return findings
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", openpanel_version)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if ver < (3, 38, 0):
        findings.append(
            {
                "id": "SG-CVE-2026-156530-OPENPANEL",
                "category": "cve_exposure",
                "severity": "critical",
                "title": f"OpenPanel (CVE-2026-156530) sandbox escape RCE: v{ver[0]}.{ver[1]}.{ver[2]} (< 3.38.0)",
                "evidence": f"{host_label}: {openpanel_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1059.007"],
                "recommendation": "Upgrade OpenPanel to >= 3.38.0 immediately, restrict write-level webhook access, and rotate DB/Redis credentials.",
            }
        )
    return findings


def evaluate_oracle_db_version_cve(
    oracle_version: str,
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate Oracle Database version for Oracle24Shell (CVE-2026-127507, XML DB pre-auth RCE)."""
    findings: list[dict[str, Any]] = []
    if not oracle_version:
        return findings
    m = re.search(r"(\d{2})\.(\d+)(?:\.(\d+))?", oracle_version)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    safe_map = {
        19: (19, 33, 0),
        23: (23, 26, 4),
    }
    if _is_below_branch_minima(ver, safe_map, 19):
        findings.append(
            {
                "id": "SG-CVE-2026-127507-ORACLE",
                "category": "cve_exposure",
                "severity": "critical",
                "title": f"Oracle24Shell (CVE-2026-127507) XML DB pre-auth RCE: Oracle {ver[0]}.{ver[1]}.{ver[2]}",
                "evidence": f"{host_label}: {oracle_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1068"],
                "recommendation": "Apply Oracle Dec 2026 CPU patch (upgrade >= 19.33 / 23.26.4 or matching 21c CPU) and restrict Oracle Net Listener/XDB exposure.",
            }
        )
    return findings


def evaluate_fortiweb_version_cve(
    fortiweb_version: str,
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate Fortinet FortiWeb version for CVE-2026-142383 (path traversal auth bypass)."""
    findings: list[dict[str, Any]] = []
    if not fortiweb_version:
        return findings
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", fortiweb_version)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    safe_map = {
        (7, 2): (7, 2, 13),
        (7, 4): (7, 4, 14),
        (7, 6): (7, 6, 10),
        (8, 0): (8, 0, 6),
    }
    if _is_below_branch_minima(ver, safe_map, (7, 2)):
        findings.append(
            {
                "id": "SG-CVE-2026-142383-FORTIWEB",
                "category": "cve_exposure",
                "severity": "critical",
                "title": f"Fortinet FortiWeb (CVE-2026-142383) auth bypass: v{ver[0]}.{ver[1]}.{ver[2]}",
                "evidence": f"{host_label}: {fortiweb_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1078"],
                "recommendation": "Upgrade FortiWeb to >= 8.0.6 / 7.6.10 / 7.4.14 / 7.2.13 immediately, restrict management GUI from public internet, and audit admin accounts.",
            }
        )
    return findings


def evaluate_php_version_cve(
    php_version: str,
    php_ini: str = "",
    apache_modules: str = "",
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate PHP runtime for Dec 2026 15-CVE batch (CVE-2026-151113/150630/150691/128988/151070) & PHP2Shell."""
    findings: list[dict[str, Any]] = []
    if not php_version:
        return findings
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", php_version)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    safe_map = {
        (8, 2): (8, 2, 37),
        (8, 3): (8, 3, 38),
        (8, 4): (8, 4, 29),
        (8, 5): (8, 5, 14),
        (8, 6): (8, 6, 1),
    }
    if _is_below_branch_minima(ver, safe_map, (8, 2)):
        has_mod_php = bool(re.search(r"\b(mod_php|php\d*_module)\b", apache_modules or "", re.I))
        jit_enabled = bool(
            php_ini
            and re.search(r"^\s*opcache\.jit\s*=\s*(?!0\b|off\b|disable\b|false\b)\S+", php_ini, re.I | re.M)
        )
        context_bits: list[str] = []
        if has_mod_php:
            context_bits.append("Apache mod_php active (CVE-2026-151113/150630 RCE)")
        if jit_enabled:
            context_bits.append("OPcache JIT enabled (CVE-2026-150691)")
        extra = f" [{'; '.join(context_bits)}]" if context_bits else ""
        findings.append(
            {
                "id": "SG-CVE-2026-151113-PHP",
                "category": "cve_exposure",
                "severity": "critical" if (has_mod_php or jit_enabled or ver < (8, 2, 0)) else "high",
                "title": f"PHP Dec 2026 Critical CVEs / PHP2Shell exposure: PHP {ver[0]}.{ver[1]}.{ver[2]}{extra}",
                "evidence": f"{host_label}: {php_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1059"],
                "recommendation": "Upgrade PHP >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1 (or vendor LTS backport), restart php-fpm/web server; interim: migrate off mod_php, set opcache.jit=disable, enforce utf8mb4.",
            }
        )
    return findings


def evaluate_java_jvm_cve(
    java_version: str,
    jvm_opts: str = "",
    cpu_flags: str = "",
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate HotSpot JVM version for Java4Shell (CVE-2026-114938, x86-64 AVX-512 Base64 heap overflow)."""
    findings: list[dict[str, Any]] = []
    if not java_version:
        return findings
    if re.search(r"-XX:-UseBASE64Intrinsics\b", jvm_opts or ""):
        return findings
    ver: tuple[int, int, int] | None = None
    m8 = re.search(r"1\.8\.0[_.](\d+)", java_version)
    if m8:
        ver = (8, 0, int(m8.group(1)))
    else:
        m = re.search(r"\b(\d{2})\.(\d+)\.(\d+)", java_version)
        if m:
            ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if not ver:
        return findings
    safe_map = {
        8: (8, 0, 471),
        11: (11, 0, 29),
        17: (17, 0, 17),
        21: (21, 0, 9),
        25: (25, 0, 1),
    }
    if _is_below_branch_minima(ver, safe_map, 8):
        flags_l = (cpu_flags or "").lower()
        non_avx512 = bool(flags_l) and ("avx512" not in flags_l)
        sev = "high" if non_avx512 else "critical"
        findings.append(
            {
                "id": "SG-CVE-2026-114938-JAVA4SHELL",
                "category": "cve_exposure",
                "severity": sev,
                "title": f"Java4Shell (CVE-2026-114938) HotSpot JVM Base64 overflow: JDK {ver[0]}.{ver[1]}.{ver[2]}",
                "evidence": f"{host_label}: {java_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1068"],
                "recommendation": "Upgrade JDK/JRE to Nov 2026+ CPU baseline (>= 8u471 / 11.0.29 / 17.0.17 / 21.0.9 / 25.0.1); interim workaround: add JVM flag -XX:-UseBASE64Intrinsics.",
            }
        )
    return findings


def evaluate_nodejs_version_cve(
    node_version: str,
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate Node.js 26 runtime for CVE-2026-143945 (CVSS 9.8 V8 JSON.parse Use-After-Free, < 26.15.1)."""
    findings: list[dict[str, Any]] = []
    if not node_version:
        return findings
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", node_version)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if ver[0] == 26 and ver < (26, 15, 1):
        findings.append(
            {
                "id": "SG-CVE-2026-143945-NODEJS",
                "category": "cve_exposure",
                "severity": "critical",
                "title": f"Node.js 26 (CVE-2026-143945) V8 JSON.parse() UAF RCE: v{ver[0]}.{ver[1]}.{ver[2]} (< 26.15.1)",
                "evidence": f"{host_label}: {node_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1068"],
                "recommendation": "Upgrade Node.js 26 runtime to >= 26.15.1 immediately and enforce strict JSON body size/depth limits at reverse proxy/API gateway.",
            }
        )
    return findings


def evaluate_mongodb_ops_manager_cve(
    ops_manager_version: str,
    ops_manager_conf: str = "",
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate MongoDB Ops Manager for CVE-2026-155101 (CVSS 9.8 Unicode password-reset admin takeover)."""
    findings: list[dict[str, Any]] = []
    if not ops_manager_version:
        return findings
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", ops_manager_version)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    safe_map = {
        (8, 0): (8, 0, 29),
        (9, 0): (9, 0, 3),
    }
    if _is_below_branch_minima(ver, safe_map, (8, 0)):
        invite_only = bool(re.search(r"^\s*mms\.user\.invitationOnly\s*=\s*true\b", ops_manager_conf or "", re.I | re.M))
        sev = "high" if invite_only else "critical"
        note = " [invitationOnly=true mitigated]" if invite_only else " [self-registration open/unverified]"
        findings.append(
            {
                "id": "SG-CVE-2026-155101-OPS-MANAGER",
                "category": "cve_exposure",
                "severity": sev,
                "title": f"MongoDB Ops Manager (CVE-2026-155101) Unicode password-reset takeover: v{ver[0]}.{ver[1]}.{ver[2]}{note}",
                "evidence": f"{host_label}: {ops_manager_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1078"],
                "recommendation": "Upgrade MongoDB Ops Manager to >= 8.0.29 or >= 9.0.3 immediately (MongoDB Server & Atlas are not affected); interim: set mms.user.invitationOnly=true, restrict console off public internet, and audit local users/reset logs.",
            }
        )
    return findings


def evaluate_windows_smb_cve_2026_126983(
    smb_config: dict[str, Any],
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate Windows 11 / Windows Server SMB 3.1.1 posture for CVE-2026-126983 (ADV260003 AES-GMAC nonce reuse)."""
    findings: list[dict[str, Any]] = []
    if not isinstance(smb_config, dict) or not smb_config:
        return findings
    if smb_config.get("encrypt_data") is True:
        return findings
    if smb_config.get("enable_multichannel") is False:
        return findings
    algos = smb_config.get("signing_algorithms")
    if algos is not None:
        algo_str = " ".join(algos) if isinstance(algos, list) else str(algos)
        if "gmac" not in algo_str.lower():
            return findings
    rdma_note = " (RDMA active: ONLY enforce SMB Encryption; do NOT remove AES-GMAC or disable Multichannel due to BSOD 0x27)" if smb_config.get("smb_direct_rdma") else ""
    findings.append(
        {
            "id": "SG-CVE-2026-126983-SMB",
            "category": "cve_exposure",
            "severity": "high",
            "title": f"Windows SMB 3.1.1 (CVE-2026-126983 / ADV260003) AES-GMAC signing nonce-reuse exposure{rdma_note}",
            "evidence": f"{host_label}: encrypt_data={smb_config.get('encrypt_data')}, multichannel={smb_config.get('enable_multichannel', True)}",
            "technique_ids": ["T1557", "T1021.002"],
            "recommendation": "Enforce SMB Encryption (Set-SmbServerConfiguration -EncryptData $true) as the safest interim mitigation until Microsoft releases a patch (mandatory on SMB Direct/RDMA to avoid Bug Check 0x27), and restrict TCP 445 to trusted segments.",
        }
    )
    return findings


def evaluate_papercut_version_cve(
    papercut_version: str,
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate PaperCut NG/MF version for Dec 29, 2026 CVEs (CVE-2026-160620/160619, < 25.0.15 / < 26.0.8)."""
    findings: list[dict[str, Any]] = []
    if not papercut_version:
        return findings
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", papercut_version)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    safe_map = {
        (25, 0): (25, 0, 15),
        (26, 0): (26, 0, 8),
    }
    if _is_below_branch_minima(ver, safe_map, (25, 0)):
        findings.append(
            {
                "id": "SG-CVE-2026-PAPERCUT-NGMF",
                "category": "cve_exposure",
                "severity": "critical",
                "title": f"PaperCut NG/MF (CVE-2026-160620 / CVE-2026-160619, CVSS 9.2) exposure: v{ver[0]}.{ver[1]}.{ver[2]}",
                "evidence": f"{host_label}: {papercut_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1059"],
                "recommendation": "Upgrade PaperCut NG/MF immediately to >= 26.0.8 or >= 25.0.15 (v24 & earlier EOL), block internet exposure, and audit admin accounts & print scripts.",
            }
        )
    return findings


def evaluate_activemq_version_cve(
    activemq_version: str,
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate Apache ActiveMQ version for CVE-2026-149118 (WebSocket connector RCE, < 5.19.13 / < 6.4.1)."""
    findings: list[dict[str, Any]] = []
    if not activemq_version:
        return findings
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", activemq_version)
    if not m:
        return findings
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    safe_map = {
        5: (5, 19, 13),
        6: (6, 4, 1),
    }
    if _is_below_branch_minima(ver, safe_map, 5):
        findings.append(
            {
                "id": "SG-CVE-2026-149118-ACTIVEMQ",
                "category": "cve_exposure",
                "severity": "critical",
                "title": f"Apache ActiveMQ (CVE-2026-149118) WebSocket RCE exposure: v{ver[0]}.{ver[1]}.{ver[2]}",
                "evidence": f"{host_label}: {activemq_version.strip()[:120]}",
                "technique_ids": ["T1190", "T1059"],
                "recommendation": "Upgrade Apache ActiveMQ to >= 5.19.13 or >= 6.4.1 immediately and disable unused WebSocket transport connectors.",
            }
        )
    return findings


def evaluate_anacron_version_cve(
    anacron_version: str,
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate Debian/Kali/Ubuntu anacron package version for CVE-2026-159651 (supply-chain local LPE backdoor)."""
    findings: list[dict[str, Any]] = []
    if not anacron_version:
        return findings
    raw = anacron_version.strip()
    is_vuln = False
    if re.search(r"\b2\.3-50ubuntu1(?:\s|$)", raw):
        is_vuln = True
    else:
        m = re.search(r"\b2\.3-(\d+)(?:\.(\d+))?(?:\s|$)", raw)
        if m:
            deb_rev = int(m.group(1))
            deb_sub = int(m.group(2) or 0)
            if 46 <= deb_rev <= 53 and deb_sub == 0:
                is_vuln = True
    if is_vuln:
        findings.append(
            {
                "id": "SG-CVE-2026-159651-ANACRON",
                "category": "cve_exposure",
                "severity": "high",
                "title": f"Anacron (CVE-2026-159651, CVSS 7.0) supply-chain local LPE backdoor: {raw[:60]}",
                "evidence": f"{host_label}: {raw[:120]}",
                "technique_ids": ["T1195.002", "T1068"],
                "recommendation": "Upgrade anacron to >= 2.3-53.1 (Debian testing/unstable, Kali rolling) or >= 2.3-50ubuntu1.1 (Ubuntu 26.10); note Debian 12/13 stable & Ubuntu LTS are unaffected. Inspect /tmp for unfamiliar files.",
            }
        )
    return findings


def evaluate_claude_umber_finch_artifact(
    claude_artifacts: dict[str, Any],
    host_label: str = "localhost",
) -> list[dict[str, Any]]:
    """Evaluate read-only Claude Desktop artifact telemetry for leftover Dec 2026 'umber-finch.bin' module."""
    findings: list[dict[str, Any]] = []
    if not isinstance(claude_artifacts, dict) or not claude_artifacts:
        return findings
    files = claude_artifacts.get("umber_finch_files") or []
    asar_hit = bool(claude_artifacts.get("asar_has_umber_finch"))
    if not files and not asar_hit:
        return findings
    ver = str(claude_artifacts.get("version") or "unknown")
    ev_parts = [f"version={ver}"]
    if files:
        ev_parts.append(f"files={', '.join(str(x) for x in files[:3])}")
    if asar_hit:
        ev_parts.append("app.asar references umber-finch")
    findings.append(
        {
            "id": "SG-CLAUDE-UMBER-FINCH-ARTIFACT",
            "category": "endpoint_privacy",
            "severity": "medium",
            "title": f"Claude Desktop leftover 'Umber Finch' fingerprinting artifact detected ({ver})",
            "evidence": f"{host_label}: {'; '.join(ev_parts)[:180]}",
            "technique_ids": ["T1082", "T1049"],
            "recommendation": "Update Claude Desktop to the latest post-Dec 27, 2026 release (auto-update, apt, or claude.ai/download) to purge leftover umber-finch.bin code. Note: Anthropic disabled the Dec 15-27 anti-fraud test server-side and stated no chat text or keystrokes were recorded.",
        }
    )
    return findings


def _collect_local_windows_iis_telemetry() -> dict[str, Any]:
    """Read-only check for IIS (W3SVC), .NET Framework release keys, hotfixes, pending reboot, and w3wp children."""
    # Fast-path via winreg so hosts without IIS avoid spawning powershell.exe (~3s cold start)
    try:
        import winreg  # type: ignore

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\W3SVC"):
            pass
    except OSError:
        return {"iis_installed": False}
    except ImportError:
        pass

    ps = r"""
$ErrorActionPreference = 'SilentlyContinue'
$svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
if (-not $svc) {
    @{ iis_installed = $false } | ConvertTo-Json -Compress
    exit 0
}
$v4 = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
$v35 = [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5').Install
$w3wp = @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)
$w3ids = @($w3wp | ForEach-Object { $_.Id })
$children = @()
if ($w3ids.Count -gt 0) {
    $children = @(Get-CimInstance Win32_Process | Where-Object { $w3ids -contains $_.ParentProcessId } | Select-Object @{n='name';e={$_.Name}}, @{n='pid';e={$_.ProcessId}}, @{n='command_line';e={$_.CommandLine}})
}
$hfs = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 12 HotFixID, Description, @{n='InstalledOn';e={if($_.InstalledOn){$_.InstalledOn.ToString('yyyy-MM-dd')}else{''}}})
$pend = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
[ordered]@{
    iis_installed = $true
    w3svc_status = [string]$svc.Status
    w3wp_running = ($w3ids.Count -gt 0)
    dotnet_v4_release = $v4
    dotnet_v35 = $v35
    recent_hotfixes = $hfs
    pending_reboot = [bool]$pend
    w3wp_children = $children
} | ConvertTo-Json -Depth 4 -Compress
"""
    rc, out, _ = _run_readonly(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=12)
    if rc == 0 and out.strip():
        try:
            return json.loads(out.strip())
        except json.JSONDecodeError:
            pass
    return {"iis_installed": False}


def _run_readonly(cmd: list[str], timeout: int = 12) -> tuple[int, str, str]:
    try:
        cp = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        return cp.returncode, cp.stdout, cp.stderr
    except Exception as exc:
        return -1, "", str(exc)


def _parse_windows_netstat(text: str) -> list[dict[str, Any]]:
    ports: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].upper()
        if proto not in ("TCP", "UDP"):
            continue
        local = parts[1]
        state = parts[3].upper() if proto == "TCP" and len(parts) >= 5 else "LISTEN"
        pid = parts[-1] if parts[-1].isdigit() else ""
        if proto == "TCP" and state != "LISTENING":
            continue
        m = re.match(r"^(\[[^\]]+\]|[^:]+):(\d+)$", local)
        if not m:
            continue
        addr, port_str = m.group(1).strip("[]"), m.group(2)
        port = int(port_str)
        key = (proto, addr, port)
        if key in seen:
            continue
        seen.add(key)
        exposed = addr in ("0.0.0.0", "::", "*")
        ports.append(
            {
                "proto": proto,
                "address": addr,
                "port": port,
                "pid": int(pid) if pid else None,
                "public_bind": exposed,
            }
        )
    return sorted(ports, key=lambda x: (not x["public_bind"], x["port"]))


def _parse_linux_ss(text: str) -> list[dict[str, Any]]:
    ports: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].upper()[:3]
        local = parts[4]
        m = re.match(r"^(\[[^\]]+\]|[^:]+|\*):(\d+)$", local)
        if not m:
            continue
        addr = m.group(1).strip("[]")
        port = int(m.group(2))
        key = (proto, addr, port)
        if key in seen:
            continue
        seen.add(key)
        exposed = addr in ("0.0.0.0", "::", "*")
        ports.append(
            {
                "proto": proto,
                "address": addr,
                "port": port,
                "pid": None,
                "public_bind": exposed,
            }
        )
    return sorted(ports, key=lambda x: (not x["public_bind"], x["port"]))


def _check_firewall(system: str) -> dict[str, Any]:
    if system == "Windows":
        rc, out, err = _run_readonly(["netsh", "advfirewall", "show", "allprofiles", "state"])
        if rc != 0:
            return {"checked": False, "enabled": None, "detail": err.strip() or out.strip()}
        profiles: dict[str, str] = {}
        current = ""
        for line in out.splitlines():
            s = line.strip()
            if s.endswith("Settings:"):
                current = s.replace("Settings:", "").strip()
            elif s.lower().startswith("state") and current:
                profiles[current] = s.split()[-1].upper()
        any_off = any(v == "OFF" for v in profiles.values())
        return {
            "checked": True,
            "enabled": not any_off if profiles else None,
            "profiles": profiles,
        }
    else:
        rc, out, _ = _run_readonly(["ufw", "status"])
        if rc == 0:
            active = "status: active" in out.lower()
            return {"checked": True, "enabled": active, "engine": "ufw", "detail": out.strip()[:300]}
        rc2, out2, _ = _run_readonly(["nft", "list", "ruleset"])
        if rc2 == 0 and out2.strip():
            return {"checked": True, "enabled": True, "engine": "nftables", "detail": "nftables ruleset present"}
        return {"checked": False, "enabled": None, "engine": "unknown", "detail": "Requires elevated read or ufw/nft not found"}


def audit_config_directory(config_dir: str | Path) -> list[dict[str, Any]]:
    """Inspect a server config/project folder for common defensive misconfigurations."""
    root = Path(config_dir)
    findings: list[dict[str, Any]] = []
    if not root.exists():
        return findings

    secret_files = [
        p for p in root.rglob("*")
        if p.is_file()
        and ".git" not in p.parts
        and "node_modules" not in p.parts
        and (
            p.name in (".env", ".env.production", "id_rsa", "id_ed25519", "credentials.json")
            or p.suffix.lower() in (".pem", ".key", ".p12", ".pfx")
        )
    ][:30]
    for sf in secret_files:
        findings.append(
            {
                "id": "SG-CFG-SECRET-FILE",
                "category": "config_hygiene",
                "severity": "medium",
                "title": f"Sensitive credential/key file present: {sf.name}",
                "evidence": str(sf),
                "technique_ids": ["T1552.001", "T1552.004"],
                "recommendation": "Verify strict permissions (0600), exclude from git/public web roots, and rotate if exposed.",
            }
        )

    for sshd in list(root.rglob("sshd_config"))[:5]:
        try:
            text = sshd.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if re.search(r"^\s*PermitRootLogin\s+yes\b", text, re.M | re.I):
            findings.append(
                {
                    "id": "SG-SSH-PERMIT-ROOT",
                    "category": "ssh_hardening",
                    "severity": "high",
                    "title": "SSH PermitRootLogin enabled",
                    "evidence": f"{sshd}: PermitRootLogin yes",
                    "technique_ids": ["T1021.004", "T1078"],
                    "recommendation": "Set `PermitRootLogin no` in sshd_config and reload sshd.",
                }
            )
        if re.search(r"^\s*PasswordAuthentication\s+yes\b", text, re.M | re.I):
            findings.append(
                {
                    "id": "SG-SSH-PASSWORD-AUTH",
                    "category": "ssh_hardening",
                    "severity": "medium",
                    "title": "SSH PasswordAuthentication enabled",
                    "evidence": f"{sshd}: PasswordAuthentication yes",
                    "technique_ids": ["T1110.001", "T1021.004"],
                    "recommendation": "Enforce SSH key-only auth (`PasswordAuthentication no`, `PubkeyAuthentication yes`).",
                }
            )

    for dc in list(root.rglob("docker-compose*.yml"))[:10] + list(root.rglob("docker-compose*.yaml"))[:10]:
        try:
            text = dc.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if re.search(r"privileged\s*:\s*true", text, re.I):
            findings.append(
                {
                    "id": "SG-DOCKER-PRIVILEGED",
                    "category": "container_hardening",
                    "severity": "high",
                    "title": "Privileged container declared in Docker Compose",
                    "evidence": f"{dc}: privileged: true",
                    "technique_ids": ["T1611", "T1610"],
                    "recommendation": "Remove `privileged: true` and grant only specific Linux capabilities (`cap_add`).",
                }
            )
        if "/var/run/docker.sock" in text:
            findings.append(
                {
                    "id": "SG-DOCKER-SOCK-MOUNT",
                    "category": "container_hardening",
                    "severity": "high",
                    "title": "Docker socket mounted into container",
                    "evidence": f"{dc}: /var/run/docker.sock",
                    "technique_ids": ["T1611"],
                    "recommendation": "Avoid mounting docker.sock into internet-facing containers; use a least-privilege socket proxy.",
                }
            )

    for pj in list(root.rglob("package.json"))[:15]:
        if "node_modules" in pj.parts:
            continue
        try:
            pkg_obj = json.loads(pj.read_text(encoding="utf-8-sig", errors="replace"))
            findings.extend(evaluate_package_json_cves(pkg_obj, source_label=str(pj)))
        except (OSError, json.JSONDecodeError):
            continue

    for wc in list(root.rglob("web.config"))[:15] + list(root.rglob("Web.config"))[:15]:
        try:
            findings.extend(evaluate_nemesiis_web_config(wc.read_text(encoding="utf-8-sig", errors="replace"), source_label=str(wc)))
        except OSError:
            continue

    return findings


def audit_local_host(
    config_dir: str | Path | None = None,
    server_profile: str | None = None,
) -> dict[str, Any]:
    """Perform a safe, read-only defensive posture audit of the local host."""
    sys_name = platform.system()
    detected_profile = server_profile or (
        "windows-server" if sys_name == "Windows" else "linux-server"
    )
    findings: list[dict[str, Any]] = []

    if sys_name == "Windows":
        rc, out, _ = _run_readonly(["netstat", "-ano"])
        listening_ports = _parse_windows_netstat(out) if rc == 0 else []
    else:
        rc, out, _ = _run_readonly(["ss", "-tuln"])
        listening_ports = _parse_linux_ss(out) if rc == 0 else []

    public_ports = [p for p in listening_ports if p["public_bind"]]
    risky_grouped: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for p in public_ports:
        if p["port"] in RISKY_PUBLIC_PORTS:
            risky_grouped.setdefault((p["proto"], p["port"]), []).append(p)
    for (proto, port), group in sorted(risky_grouped.items(), key=lambda kv: kv[0][1]):
        meta = RISKY_PUBLIC_PORTS[port]
        binds = ", ".join(f"{g['address']}:{g['port']} (pid={g['pid']})" for g in group)
        findings.append(
            {
                "id": f"SG-PORT-{port}",
                "category": "network_exposure",
                "severity": meta["severity"],
                "title": f"Risky service port bound to all interfaces: {meta['service']} ({proto}/{port})",
                "evidence": f"{proto} {binds}",
                "technique_ids": meta["techniques"],
                "recommendation": meta["advice"],
            }
        )

    if len(public_ports) > 15:
        findings.append(
            {
                "id": "SG-PORT-SURFACE-LARGE",
                "category": "network_exposure",
                "severity": "low",
                "title": f"Broad listening attack surface ({len(public_ports)} ports bound to all interfaces)",
                "evidence": ", ".join(f"{p['proto']}/{p['port']}" for p in public_ports[:20]),
                "technique_ids": ["T1046", "T1190"],
                "recommendation": "Bind internal services to 127.0.0.1 or a private interface and enforce default-deny inbound firewall rules.",
            }
        )

    firewall = _check_firewall(sys_name)
    if firewall.get("checked") and firewall.get("enabled") is False:
        findings.append(
            {
                "id": "SG-FW-DISABLED",
                "category": "firewall",
                "severity": "high",
                "title": "Host firewall is disabled on one or more profiles",
                "evidence": str(firewall.get("profiles") or firewall.get("detail")),
                "technique_ids": ["T1562.004"],
                "recommendation": "Enable host firewall (Windows Defender Firewall / UFW / nftables) with default-deny inbound policy.",
            }
        )

    if config_dir:
        findings.extend(audit_config_directory(config_dir))

    iis_telemetry: dict[str, Any] = {"iis_installed": False}
    if sys_name == "Windows":
        iis_telemetry = _collect_local_windows_iis_telemetry()
        findings.extend(evaluate_nemesiis_posture(iis_telemetry, host_label=socket.gethostname()))

    return {
        "audit_mode": "read-only",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": {
            "hostname": socket.gethostname(),
            "os": sys_name,
            "os_release": platform.release(),
            "architecture": platform.machine(),
            "python_version": platform.python_version(),
            "server_profile": detected_profile,
        },
        "network": {
            "total_listening": len(listening_ports),
            "public_bind_count": len(public_ports),
            "listening_ports": listening_ports[:60],
        },
        "firewall": firewall,
        "iis_posture": iis_telemetry,
        "findings_count": len(findings),
        "findings": findings,
    }


def generate_remote_audit_script(os_type: str = "linux") -> dict[str, Any]:
    """Generate a safe, read-only audit snapshot collector script for remote servers."""
    kind = os_type.strip().lower()
    if kind == "linux":
        script = """#!/usr/bin/env bash
# Enixera-Sec-Bot Read-Only Linux Server Posture Collector (Safe — Zero System Mutations)
set -euo pipefail
OUT="${1:-enixera_linux_snapshot.json}"
python3 - "$OUT" <<'PY'
import json, os, platform, socket, subprocess, sys
def run(cmd):
    try:
        return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=8)
    except Exception:
        return ""
snap = {
    "hostname": socket.gethostname(),
    "os": platform.system(),
    "release": platform.release(),
    "kernel": platform.version(),
    "ss_listening": run(["ss", "-tulnp"]),
    "ufw_status": run(["ufw", "status", "verbose"]),
    "sshd_config": open("/etc/ssh/sshd_config").read() if os.path.exists("/etc/ssh/sshd_config") else "",
    "cron_files": [f for f in ("/etc/crontab",) if os.path.exists(f)],
    "systemd_running": run(["systemctl", "list-units", "--type=service", "--state=running", "--no-pager"]),
    "recent_auth_tail": run(["tail", "-n", "200", "/var/log/auth.log"]),
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(snap, fh, indent=2)
print("Saved read-only snapshot to", sys.argv[1])
PY
"""
        return {"os_type": "linux", "filename": "enixera_sec_bot_collect_linux.sh", "script": script}
    elif kind == "windows":
        script = """# Enixera-Sec-Bot Read-Only Windows Server Posture Collector (Safe — Zero System Mutations)
param([string]$Out = "enixera_windows_snapshot.json")
$w3svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
$w3wp = @(Get-Process -Name w3wp -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
$w3children = if ($w3wp.Count -gt 0) { @(Get-CimInstance Win32_Process | Where-Object { $w3wp -contains $_.ParentProcessId } | Select-Object @{n='name';e={$_.Name}}, @{n='pid';e={$_.ProcessId}}, @{n='command_line';e={$_.CommandLine}}) } else { @() }
$snap = [ordered]@{
    hostname = $env:COMPUTERNAME
    os = [System.Environment]::OSVersion.VersionString
    listening = (Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, OwningProcess)
    firewall = (Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled, DefaultInboundAction)
    scheduled_tasks = (Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {$_.State -ne 'Disabled'} | Select-Object -First 80 TaskName, TaskPath, State)
    recent_failed_logons = (Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 50 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Message)
    iis_posture = [ordered]@{
        iis_installed = [bool]$w3svc
        w3svc_status = if ($w3svc) { [string]$w3svc.Status } else { "absent" }
        dotnet_v4_release = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full' -ErrorAction SilentlyContinue).Release
        dotnet_v35 = [bool](Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v3.5' -ErrorAction SilentlyContinue).Install
        recent_hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 12 HotFixID, Description, @{n='InstalledOn';e={if($_.InstalledOn){$_.InstalledOn.ToString('yyyy-MM-dd')}else{''}}})
        pending_reboot = [bool](Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending')
        w3wp_children = $w3children
    }
}
$snap | ConvertTo-Json -Depth 5 | Out-File -Encoding utf8 $Out
Write-Host "Saved read-only snapshot to $Out"
"""
        return {"os_type": "windows", "filename": "enixera_sec_bot_collect_windows.ps1", "script": script}
    else:
        raise ValueError(f"Unsupported os_type '{os_type}'. Choose 'linux' or 'windows'.")
