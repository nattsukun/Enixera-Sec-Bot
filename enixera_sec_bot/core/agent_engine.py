"""Autonomous AI Server Security Agent orchestrator.

Combines:
1. Local/Snapshot Host Posture Audit (Read-Only)
2. Server Log Threat Hunting (MITRE ATT&CK mapped)
3. REA (morluto/rea) Suspicious Artifact Triage
4. 12,007-Rule MITRE ATT&CK Detection Catalog Coverage & Rule Recommendations
5. Risk Scoring (0-100) + Safe Dry-Run Defensive Hardening Playbook & Markdown Report
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from enixera_sec_bot.core.host_audit import audit_local_host
from enixera_sec_bot.core.log_hunter import scan_log_paths
from enixera_sec_bot.core.rea_bridge import rea_status, triage_artifact
from enixera_sec_bot.core.rules_db import (
    SERVER_PROFILES,
    coverage_matrix,
    default_project_root,
    search_rules,
)

SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 14,
    "medium": 6,
    "low": 2,
    "info": 0,
}


def compute_risk_score(findings: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    raw = 0
    for f in findings:
        sev = str(f.get("severity", "info")).lower()
        if sev not in counts:
            sev = "info"
        counts[sev] += 1
        raw += SEVERITY_WEIGHTS[sev]
    score = min(100, raw)
    if score == 0:
        grade = "A"
    elif score <= 15:
        grade = "B"
    elif score <= 35:
        grade = "C"
    elif score <= 65:
        grade = "D"
    else:
        grade = "F"
    return {"risk_score": score, "grade": grade, "severity_counts": counts}


def build_hardening_playbook(
    server_profile: str,
    findings: list[dict[str, Any]],
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Generate a safe, non-destructive, human-approved defensive hardening playbook."""
    prof_key = server_profile if server_profile in SERVER_PROFILES else "linux-server"
    prof = SERVER_PROFILES[prof_key]

    immediate_p0: list[dict[str, Any]] = []
    short_term_p1: list[dict[str, Any]] = []

    for f in findings:
        sev = str(f.get("severity", "low")).lower()
        item = {
            "finding_id": f.get("id", "SG-ITEM"),
            "severity": sev,
            "title": f.get("title", ""),
            "technique_ids": f.get("technique_ids", []),
            "action": f.get("recommendation", "Review and harden according to least-privilege principles."),
        }
        if sev in ("critical", "high"):
            immediate_p0.append(item)
        else:
            short_term_p1.append(item)

    baseline_controls: dict[str, list[str]] = {
        "linux-server": [
            "Enforce SSH key-only authentication (`PasswordAuthentication no`, `PermitRootLogin no`), upgrade OpenSSH >= 9.8p1 (`CVE-2024-6387`), and restrict port 22 via UFW/nftables or VPN.",
            "Enable `auditd` with CIS/Sigma rules monitoring execve, `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/cron*`, and `/etc/systemd/system`.",
            "Enable automatic security updates (`unattended-upgrades`), `fail2ban`, and default-deny inbound firewall (`ufw default deny incoming`).",
            "Ship logs (`auth.log`, `audit.log`, `nginx/access.log`) to an append-only off-host SIEM/log store so attackers cannot wipe local trails.",
        ],
        "windows-server": [
            "Deploy Sysmon (SwiftOnSecurity / Olaf Hartong modular config) + PowerShell Script Block Logging (Event ID 4104).",
            "Place RDP (3389) and WinRM (5985/5986) strictly behind VPN/Zero-Trust; enable NLA, MFA, and Windows Defender Firewall on all profiles.",
            "Enable LSA Protection (RunAsPPL) and Credential Guard to defend against LSASS dumping (`T1003.001`).",
            "Restrict SMB (445) to internal VLANs and enforce tiered admin accounts with least privilege.",
            "For IIS / classic ASP.NET (.NET Framework 3.5 / 4.6.2–4.8.1): apply December 2026 .NET & IIS security updates (CVE-2026-142748 NemesIIS, CVE-2026-145705, CVE-2026-105519), perform a full host reboot, and rotate ASP.NET machineKey secrets if anomalous w3wp.exe children occur.",
        ],
        "container-k8s": [
            "Forbid `privileged: true`, hostPID/hostNetwork, and `/var/run/docker.sock` mounts via Pod Security Standards (`restricted`).",
            "Upgrade Kubernetes control plane & `k8s.io/client-go` (`>= 1.37.4 / 1.36.8 / 1.35.12`) to mitigate `CVE-2026-124275` & `CVE-2026-126533`.",
            "Run containers as non-root with `readOnlyRootFilesystem: true` and dropped Linux capabilities (`drop: [ALL]`).",
            "Enable Kubernetes API audit logging and runtime syscall detection (Falco/Tetragon).",
            "Apply default-deny Kubernetes NetworkPolicies for ingress and egress.",
        ],
        "web-api": [
            "Front all public web/API endpoints with WAF + rate limiting (Cloudflare / Nginx limit_req) and strict TLS 1.3; keep NGINX `>= 1.30.7` (stable) / `>= 1.31.9` (mainline) (`CVE-2026-123007` / `CVE-2026-123633`).",
            "Keep React Server Components / Next.js (`CVE-2025-55182` React2Shell) and Apache Tomcat (`CVE-2024-50379` / `readonly=true`) patched and block untrusted PUT methods.",
            "Disable directory listing, block execution in upload directories, and validate all inputs with parameterized queries.",
            "Patch PostgreSQL (`>= 18.7 / 17.12 / 16.16 / 15.20 / 14.25` for `CVE-2026-6460` / `CVE-2026-2005`) and Redis (`>= 7.2.14 / 7.4.9 / 8.2.6 / 8.4.3 / 8.6.3` for `CVE-2026-25243` / `CVE-2025-49844`), and bind databases strictly to private loopback/TLS.",
            "Enforce Cloud IMDSv2 to mitigate SSRF credential theft (`T1552.005`).",
        ],
        "cloud-infra": [
            "Enforce hardware/phishing-resistant MFA on all cloud root, IAM, and GitHub/CI-CD accounts.",
            "Enable CloudTrail / GCP Audit Logs / Azure Activity Logs across all regions with immutable storage.",
            "Replace long-lived static IAM keys with short-lived OIDC / Workload Identity Federation tokens.",
            "Alert immediately on IAM privilege escalation, KMS key import, and public bucket/repo changes.",
        ],
        "all-server": [
            "Apply Zero-Trust network segmentation (default-deny inbound/outbound, VPN/bastion for SSH/RDP).",
            "Deploy cross-platform telemetry (Linux auditd + Windows Sysmon + Cloud Audit + WAF/DNS) shipped off-host.",
            "Automate daily read-only posture + log hunting with `enixera-sec-bot` and REA artifact triage.",
            "Maintain offline/immutable backups to defend against Impact/Ransomware (`T1486`).",
        ],
    }

    primary_platform_filter = {
        "linux-server": "linux",
        "windows-server": "windows",
        "container-k8s": "kubernetes",
        "web-api": "webserver",
        "cloud-infra": "cloud",
        "all-server": "",
    }.get(prof_key, "")

    recommended_rules: list[dict[str, Any]] = []
    try:
        high_rules = search_rules(
            server_profile=prof_key,
            platform=primary_platform_filter,
            min_severity="high",
            limit=12,
            db_path=db_path,
        )
        recommended_rules = [
            {
                "rule_id": r["rule_id"],
                "title": r["title"],
                "source": r["source"],
                "severity": r["severity"],
                "tactics": r["tactics"],
                "technique_ids": r["technique_ids"],
                "platform": r["platform"],
                "source_url": r["source_url"],
            }
            for r in high_rules["rules"]
        ]
    except Exception:
        pass

    return {
        "execution_policy": "DRY-RUN ADVISORY ONLY (never auto-mutates server without explicit operator approval)",
        "server_profile": prof_key,
        "profile_label": prof["label"],
        "immediate_p0_actions": immediate_p0,
        "short_term_p1_actions": short_term_p1,
        "baseline_hardening_controls": baseline_controls.get(prof_key, baseline_controls["all-server"]),
        "recommended_telemetry": prof["recommended_telemetry"],
        "priority_mitre_detection_rules": recommended_rules,
    }


def render_markdown_report(result: dict[str, Any]) -> str:
    """Render an executive + engineering Markdown security report."""
    risk = result["risk"]
    host = result.get("host_audit", {}).get("host", {})
    pb = result["hardening_playbook"]
    lines = [
        f"# Enixera-Sec-Bot AI Server Security Assessment Report",
        "",
        f"- **Generated (UTC):** `{result['timestamp_utc']}`",
        f"- **Target Host:** `{host.get('hostname', 'N/A')}` ({host.get('os', '')} {host.get('os_release', '')})",
        f"- **Server Profile:** `{result['server_profile']}` — {pb['profile_label']}",
        f"- **Overall Risk Score:** **{risk['risk_score']}/100 (Grade {risk['grade']})**",
        f"- **Findings Summary:** Critical: `{risk['severity_counts']['critical']}` | High: `{risk['severity_counts']['high']}` | Medium: `{risk['severity_counts']['medium']}` | Low: `{risk['severity_counts']['low']}`",
        f"- **MITRE ATT&CK Rules Matched for Profile:** `{result['mitre_coverage']['total_matching_rules']:,}` rules",
        "",
        "## 1. Prioritized Findings",
        "",
    ]

    if not result["all_findings"]:
        lines.append("No high-risk findings detected during this read-only inspection.")
    else:
        lines.append("| ID | Severity | Category | Title | MITRE Techniques |")
        lines.append("|----|----------|----------|-------|------------------|")
        for f in result["all_findings"]:
            techs = ", ".join(f.get("technique_ids", [])) or "—"
            lines.append(
                f"| `{f.get('id')}` | **{str(f.get('severity', '')).upper()}** | {f.get('category', '')} | {f.get('title', '')} | `{techs}` |"
            )

    lines.extend(["", "## 2. Immediate P0 Containment & Remediation", ""])
    if pb["immediate_p0_actions"]:
        for idx, act in enumerate(pb["immediate_p0_actions"], 1):
            lines.append(f"{idx}. **[{act['severity'].upper()}] {act['title']}** (`{act['finding_id']}`)")
            lines.append(f"   - Action: {act['action']}")
    else:
        lines.append("- No P0 Critical/High blockers detected.")

    lines.extend(["", "## 3. Baseline Hardening Controls", ""])
    for idx, ctrl in enumerate(pb["baseline_hardening_controls"], 1):
        lines.append(f"{idx}. {ctrl}")

    lines.extend(["", "## 4. Recommended Telemetry & Logging Stack", ""])
    for tel in pb["recommended_telemetry"]:
        lines.append(f"- {tel}")

    if result.get("rea_triage"):
        rt = result["rea_triage"]
        lines.extend(
            [
                "",
                "## 5. REA (Reverse Engineer Anything) Artifact Triage",
                "",
                f"- **Target:** `{rt['target']}`",
                f"- **Risk Level:** `{rt['risk_level'].upper()}`",
                f"- **SHA-256:** `{rt['static_triage'].get('sha256') or 'directory'}` | **Entropy:** `{rt['static_triage'].get('entropy')}`",
                f"- **REA Engine OK:** `{rt['rea_analysis'].get('ok')}` (`{rt['rea_analysis'].get('mode')}`)",
                f"- **Static Indicators:** `{len(rt['static_triage'].get('indicators', []))}`",
            ]
        )

    lines.extend(
        [
            "",
            "## 6. Top Priority Open-Source MITRE ATT&CK Rules to Deploy",
            "",
            "| Rule Title | Source | Severity | Techniques | Platform |",
            "|------------|--------|----------|------------|----------|",
        ]
    )
    for r in pb["priority_mitre_detection_rules"][:10]:
        techs = ", ".join(r.get("technique_ids", [])) or "—"
        title_link = f"[{r['title']}]({r['source_url']})" if r.get("source_url") else r["title"]
        lines.append(
            f"| {title_link} | {r['source']} | {r['severity'].upper()} | `{techs}` | {r['platform']} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_investigation(
    server_profile: str = "linux-server",
    include_host_audit: bool = True,
    config_dir: str | Path | None = None,
    log_paths: list[str | Path] | None = None,
    artifact_path: str | Path | None = None,
    save_report_prefix: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run full AI Server Security Agent investigation loop (read-only defensive)."""
    all_findings: list[dict[str, Any]] = []

    host_res: dict[str, Any] = {}
    if include_host_audit:
        host_res = audit_local_host(config_dir=config_dir, server_profile=server_profile)
        all_findings.extend(host_res.get("findings", []))

    log_res: dict[str, Any] = {}
    if log_paths:
        log_res = scan_log_paths(log_paths, enrich_catalog=True, db_path=db_path)
        all_findings.extend(log_res.get("findings", []))

    rea_res: dict[str, Any] | None = None
    if artifact_path:
        rea_res = triage_artifact(artifact_path, db_path=db_path)
        for ind in rea_res["static_triage"]["indicators"]:
            all_findings.append(
                {
                    "id": "SG-REA-ARTIFACT",
                    "category": "rea_artifact_triage",
                    "severity": ind["severity"],
                    "title": f"Artifact indicator: {ind['label']}",
                    "evidence": f"{ind['file']} -> {ind['match']}",
                    "technique_ids": ind["technique_ids"],
                    "recommendation": "Inspect decompiled/reconstructed artifact logic via REA before permitting execution on production servers.",
                }
            )

    try:
        cov = coverage_matrix(server_profile=server_profile, db_path=db_path)
    except FileNotFoundError:
        cov = {"total_matching_rules": 0, "sources": {}, "top_techniques": [], "low_coverage_tactics": []}
    risk = compute_risk_score(all_findings)
    playbook = build_hardening_playbook(server_profile, all_findings, db_path=db_path)

    result: dict[str, Any] = {
        "agent": "enixera-sec-bot/0.5.11",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "server_profile": server_profile,
        "risk": risk,
        "host_audit": host_res,
        "log_hunt": log_res,
        "rea_triage": rea_res,
        "rea_engine_status": rea_status(),
        "mitre_coverage": {
            "total_matching_rules": cov["total_matching_rules"],
            "sources": cov["sources"],
            "top_techniques": cov["top_techniques"][:10],
            "low_coverage_tactics": cov["low_coverage_tactics"],
        },
        "findings": all_findings,
        "all_findings": all_findings,
        "hardening_playbook": playbook,
    }

    if save_report_prefix:
        prefix = Path(save_report_prefix)
        prefix.parent.mkdir(parents=True, exist_ok=True)
        json_path = Path(f"{prefix}.json")
        md_path = Path(f"{prefix}.md")
        json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        md_path.write_text(render_markdown_report(result), encoding="utf-8")
        result["saved_reports"] = {"json": str(json_path), "markdown": str(md_path)}

    return result
