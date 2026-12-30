"""Remote Server Read-Only Snapshot Analyzer (Linux VPS / Docker / Nginx & Windows Server).

Ingests JSON snapshots produced by `collectors/enixera_sec_bot_collect_linux.sh` or
`collectors/enixera_sec_bot_collect_windows.ps1`, evaluates posture + embedded logs +
container/SSH/web hardening, maps every finding to MITRE ATT&CK rules from the
12,007-rule catalog, and outputs a risk score + dry-run hardening playbook.
"""

from __future__ import annotations

import json
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from enixera_sec_bot.core.agent_engine import (
    build_hardening_playbook,
    compute_risk_score,
    render_markdown_report,
)
from enixera_sec_bot.core.host_audit import (
    RISKY_PUBLIC_PORTS,
    SUSPICIOUS_CMD_PATTERNS,
    _parse_linux_ss,
    evaluate_activemq_version_cve,
    evaluate_anacron_version_cve,
    evaluate_claude_umber_finch_artifact,
    evaluate_fortiweb_version_cve,
    evaluate_java_jvm_cve,
    evaluate_k8s_version_cve,
    evaluate_mongodb_ops_manager_cve,
    evaluate_nemesiis_posture,
    evaluate_nemesiis_web_config,
    evaluate_nginx_version_cve,
    evaluate_nodejs_version_cve,
    evaluate_openpanel_version_cve,
    evaluate_openssh_version_cve,
    evaluate_oracle_db_version_cve,
    evaluate_package_json_cves,
    evaluate_papercut_version_cve,
    evaluate_php_version_cve,
    evaluate_postgres_version_cve,
    evaluate_redis_version_cve,
    evaluate_windows_smb_cve_2026_126983,
)
from enixera_sec_bot.core.log_hunter import scan_log_paths
from enixera_sec_bot.core.rules_db import coverage_matrix


def _parse_windows_snapshot_listening(raw_list: Any) -> list[dict[str, Any]]:
    if isinstance(raw_list, dict):
        raw_list = [raw_list]
    if not isinstance(raw_list, list):
        return []
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        addr = str(item.get("LocalAddress") or item.get("address") or "").strip()
        port = item.get("LocalPort") or item.get("port")
        pid = item.get("OwningProcess") or item.get("pid")
        try:
            port_int = int(port)
        except (TypeError, ValueError):
            continue
        key = (addr, port_int)
        if key in seen:
            continue
        seen.add(key)
        exposed = addr in ("0.0.0.0", "::", "*")
        out.append(
            {
                "proto": "TCP",
                "address": addr,
                "port": port_int,
                "pid": int(pid) if pid is not None and str(pid).isdigit() else None,
                "public_bind": exposed,
            }
        )
    return sorted(out, key=lambda x: (not x["public_bind"], x["port"]))


def analyze_snapshot(
    snapshot: dict[str, Any] | str | Path,
    server_profile: str | None = None,
    save_report_prefix: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Analyze a read-only Linux or Windows remote server JSON snapshot."""
    if isinstance(snapshot, (str, Path)):
        p = Path(snapshot)
        if not p.exists():
            raise FileNotFoundError(f"Snapshot file not found: {p}")
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    else:
        data = dict(snapshot)

    os_str = str(data.get("os") or "Linux")
    is_windows = "windows" in os_str.lower() or "listening" in data
    hostname = str(data.get("hostname") or "remote-server")

    # Auto-detect server profile if not specified
    if server_profile:
        prof = server_profile
    elif is_windows:
        prof = "windows-server"
    elif data.get("docker_containers") or data.get("k8s_nodes"):
        prof = "container-k8s"
    elif data.get("nginx_config") or data.get("recent_nginx_tail"):
        prof = "web-api"
    else:
        prof = "linux-server"

    findings: list[dict[str, Any]] = []

    # 1. Listening ports analysis
    if is_windows:
        listening = _parse_windows_snapshot_listening(data.get("listening") or [])
    else:
        listening = _parse_linux_ss(str(data.get("ss_listening") or ""))

    public_ports = [p for p in listening if p["public_bind"]]
    risky_grouped: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for p in public_ports:
        if p["port"] in RISKY_PUBLIC_PORTS:
            risky_grouped.setdefault((p["proto"], p["port"]), []).append(p)

    for (proto, port), group in sorted(risky_grouped.items(), key=lambda kv: kv[0][1]):
        meta = RISKY_PUBLIC_PORTS[port]
        binds = ", ".join(f"{g['address']}:{g['port']}" for g in group)
        findings.append(
            {
                "id": f"SG-SNAP-PORT-{port}",
                "category": "network_exposure",
                "severity": meta["severity"],
                "title": f"Remote risky port exposed on all interfaces: {meta['service']} ({proto}/{port})",
                "evidence": f"{hostname} -> {proto} {binds}",
                "technique_ids": meta["techniques"],
                "recommendation": meta["advice"],
            }
        )

    # 2. Firewall status
    if is_windows:
        fw = data.get("firewall") or []
        if isinstance(fw, dict):
            fw = [fw]
        disabled_profs = [
            str(x.get("Name", "unknown"))
            for x in fw
            if isinstance(x, dict) and x.get("Enabled") in (False, 0, "False", "OFF")
        ]
        if disabled_profs:
            findings.append(
                {
                    "id": "SG-SNAP-FW-WIN-OFF",
                    "category": "firewall",
                    "severity": "high",
                    "title": f"Windows Firewall disabled on profile(s): {', '.join(disabled_profs)}",
                    "evidence": json.dumps(fw)[:240],
                    "technique_ids": ["T1562.004"],
                    "recommendation": "Enable Windows Defender Firewall across Domain, Private, and Public profiles.",
                }
            )
    else:
        ufw = str(data.get("ufw_status") or "").lower()
        nft = str(data.get("nft_ruleset") or "").strip()
        if ("status: inactive" in ufw) or (not ufw.strip() and not nft):
            findings.append(
                {
                    "id": "SG-SNAP-FW-LINUX-INACTIVE",
                    "category": "firewall",
                    "severity": "high",
                    "title": "Linux host firewall (UFW/nftables) appears inactive or unconfigured",
                    "evidence": (ufw or "no ufw/nft ruleset collected")[:200],
                    "technique_ids": ["T1562.004"],
                    "recommendation": "Enable UFW (`ufw default deny incoming && ufw allow <ssh-from-vpn> && ufw enable`) or nftables.",
                }
            )

    # 3. SSH Hardening (Linux)
    sshd_cfg = str(data.get("sshd_config") or "")
    if sshd_cfg:
        if re.search(r"^\s*PermitRootLogin\s+(yes|without-password)\b", sshd_cfg, re.M | re.I):
            findings.append(
                {
                    "id": "SG-SNAP-SSH-ROOT",
                    "category": "ssh_hardening",
                    "severity": "high",
                    "title": "SSH PermitRootLogin allows root logins",
                    "evidence": "sshd_config: PermitRootLogin enabled",
                    "technique_ids": ["T1021.004", "T1078"],
                    "recommendation": "Set `PermitRootLogin no` in /etc/ssh/sshd_config and reload sshd.",
                }
            )
        if re.search(r"^\s*PasswordAuthentication\s+yes\b", sshd_cfg, re.M | re.I):
            findings.append(
                {
                    "id": "SG-SNAP-SSH-PASS",
                    "category": "ssh_hardening",
                    "severity": "medium",
                    "title": "SSH PasswordAuthentication enabled on remote server",
                    "evidence": "sshd_config: PasswordAuthentication yes",
                    "technique_ids": ["T1110.001", "T1021.004"],
                    "recommendation": "Enforce SSH public-key authentication (`PasswordAuthentication no`).",
                }
            )
        if re.search(r"^\s*PermitEmptyPasswords\s+yes\b", sshd_cfg, re.M | re.I):
            findings.append(
                {
                    "id": "SG-SNAP-SSH-EMPTYPASS",
                    "category": "ssh_hardening",
                    "severity": "critical",
                    "title": "SSH PermitEmptyPasswords enabled",
                    "evidence": "sshd_config: PermitEmptyPasswords yes",
                    "technique_ids": ["T1078", "T1021.004"],
                    "recommendation": "Immediately set `PermitEmptyPasswords no` and audit all local accounts.",
                }
            )

    # 4. Docker / Container Security
    docker_text = str(data.get("docker_containers") or "")
    if docker_text:
        if re.search(r"privileged\s*[:=]\s*true|\"Privileged\"\s*:\s*true", docker_text, re.I):
            findings.append(
                {
                    "id": "SG-SNAP-DOCKER-PRIV",
                    "category": "container_hardening",
                    "severity": "high",
                    "title": "Running privileged Docker container detected",
                    "evidence": "Privileged=true in remote docker inspect snapshot",
                    "technique_ids": ["T1611", "T1610"],
                    "recommendation": "Remove `--privileged` and restrict Linux capabilities via least privilege.",
                }
            )
        if "/var/run/docker.sock" in docker_text:
            findings.append(
                {
                    "id": "SG-SNAP-DOCKER-SOCK",
                    "category": "container_hardening",
                    "severity": "high",
                    "title": "Docker socket (/var/run/docker.sock) mounted into running container",
                    "evidence": "/var/run/docker.sock mount found in docker snapshot",
                    "technique_ids": ["T1611"],
                    "recommendation": "Remove direct docker.sock mounts from internet-facing containers.",
                }
            )

    # 5. Nginx / Web Hardening
    nginx_cfg = str(data.get("nginx_config") or "")
    if nginx_cfg:
        if re.search(r"\bautoindex\s+on\s*;", nginx_cfg, re.I):
            findings.append(
                {
                    "id": "SG-SNAP-NGINX-AUTOINDEX",
                    "category": "web_hardening",
                    "severity": "medium",
                    "title": "Nginx directory listing (autoindex on) enabled",
                    "evidence": "nginx_config contains `autoindex on;`",
                    "technique_ids": ["T1083", "T1190"],
                    "recommendation": "Set `autoindex off;` on public Nginx server blocks.",
                }
            )
        if "server_tokens off" not in nginx_cfg.lower():
            findings.append(
                {
                    "id": "SG-SNAP-NGINX-TOKENS",
                    "category": "web_hardening",
                    "severity": "low",
                    "title": "Nginx version disclosure (`server_tokens off` missing)",
                    "evidence": "nginx_config missing `server_tokens off;`",
                    "technique_ids": ["T1592.002"],
                    "recommendation": "Add `server_tokens off;` inside Nginx `http {}` block.",
                }
            )

    # 6. Scheduled Tasks / Cron Persistence Suspicious Commands
    persist_blob = "\n".join(
        [
            str(data.get("cron_contents") or ""),
            json.dumps(data.get("scheduled_tasks") or [], ensure_ascii=False),
        ]
    )
    for label, pat, sev, techs in SUSPICIOUS_CMD_PATTERNS:
        m = pat.search(persist_blob)
        if m:
            findings.append(
                {
                    "id": f"SG-SNAP-PERSIST-{label.upper().replace(' ', '-')[:18]}",
                    "category": "persistence",
                    "severity": sev,
                    "title": f"Suspicious persistence command in cron/scheduled tasks: {label}",
                    "evidence": m.group(0)[:200],
                    "technique_ids": techs,
                    "recommendation": "Inspect scheduled job/cron owner, remove unauthorized task, and audit parent process.",
                }
            )

    # 6b. Windows IIS / .NET Framework NemesIIS (CVE-2026-142748), Autohunt IoCs & IIS2Bleed (CVE-2026-145705)
    if is_windows and isinstance(data.get("iis_posture"), dict):
        iis_tel = dict(data["iis_posture"])
        if "scheduled_tasks" not in iis_tel and isinstance(data.get("scheduled_tasks"), list):
            iis_tel["scheduled_tasks"] = data["scheduled_tasks"]
        if "local_admins" not in iis_tel and isinstance(data.get("local_admins"), list):
            iis_tel["local_admins"] = data["local_admins"]
        findings.extend(evaluate_nemesiis_posture(iis_tel, host_label=hostname))
    if data.get("web_config"):
        findings.extend(evaluate_nemesiis_web_config(str(data["web_config"]), source_label=f"{hostname}:web.config"))

    # 6c. OpenSSH regreSSHion, React2Shell, NGINX2Root, Redis, PostgreSQL & Kubernetes CVEs
    if data.get("openssh_version"):
        findings.extend(
            evaluate_openssh_version_cve(
                str(data["openssh_version"]),
                sshd_config=sshd_cfg,
                host_label=hostname,
            )
        )
    if data.get("nginx_version"):
        findings.extend(
            evaluate_nginx_version_cve(
                str(data["nginx_version"]),
                nginx_config=nginx_cfg,
                host_label=hostname,
            )
        )
    if data.get("redis_version"):
        findings.extend(evaluate_redis_version_cve(str(data["redis_version"]), host_label=hostname))
    if data.get("postgres_version"):
        findings.extend(evaluate_postgres_version_cve(str(data["postgres_version"]), host_label=hostname))
    if data.get("kube_version"):
        findings.extend(evaluate_k8s_version_cve(str(data["kube_version"]), host_label=hostname))
    if data.get("openpanel_version"):
        findings.extend(evaluate_openpanel_version_cve(str(data["openpanel_version"]), host_label=hostname))
    if data.get("oracle_version"):
        findings.extend(evaluate_oracle_db_version_cve(str(data["oracle_version"]), host_label=hostname))
    if data.get("fortiweb_version"):
        findings.extend(evaluate_fortiweb_version_cve(str(data["fortiweb_version"]), host_label=hostname))
    if data.get("php_version"):
        findings.extend(
            evaluate_php_version_cve(
                str(data["php_version"]),
                php_ini=str(data.get("php_ini") or ""),
                apache_modules=str(data.get("apache_modules") or ""),
                host_label=hostname,
            )
        )
    if data.get("java_version"):
        findings.extend(
            evaluate_java_jvm_cve(
                str(data["java_version"]),
                jvm_opts=str(data.get("jvm_opts") or ""),
                cpu_flags=str(data.get("cpu_flags") or ""),
                host_label=hostname,
            )
        )
    if data.get("node_version"):
        findings.extend(evaluate_nodejs_version_cve(str(data["node_version"]), host_label=hostname))
    if data.get("ops_manager_version"):
        findings.extend(
            evaluate_mongodb_ops_manager_cve(
                str(data["ops_manager_version"]),
                ops_manager_conf=str(data.get("ops_manager_conf") or ""),
                host_label=hostname,
            )
        )
    if isinstance(data.get("smb_config"), dict):
        findings.extend(evaluate_windows_smb_cve_2026_126983(data["smb_config"], host_label=hostname))
    if data.get("papercut_version"):
        findings.extend(evaluate_papercut_version_cve(str(data["papercut_version"]), host_label=hostname))
    if data.get("activemq_version"):
        findings.extend(evaluate_activemq_version_cve(str(data["activemq_version"]), host_label=hostname))
    if data.get("anacron_version"):
        findings.extend(evaluate_anacron_version_cve(str(data["anacron_version"]), host_label=hostname))
    if isinstance(data.get("claude_desktop_artifacts"), dict):
        findings.extend(evaluate_claude_umber_finch_artifact(data["claude_desktop_artifacts"], host_label=hostname))
    if isinstance(data.get("package_json"), dict):
        findings.extend(evaluate_package_json_cves(data["package_json"], source_label=f"{hostname}:package.json"))

    # 7. Embedded Log Tails (auth.log, nginx, auditd, IIS W3C, Windows failed logons)
    log_sections = []
    for key in ("recent_auth_tail", "recent_nginx_tail", "recent_audit_tail", "recent_iis_log_tail"):
        val = str(data.get(key) or "").strip()
        if val:
            log_sections.append(val)
    win_logons = data.get("recent_failed_logons")
    if isinstance(win_logons, list) and len(win_logons) >= 5:
        findings.append(
            {
                "id": "SG-SNAP-WIN-4625-BURST",
                "category": "log_detection",
                "severity": "high" if len(win_logons) >= 15 else "medium",
                "title": f"Windows Security Event 4625 failed logon burst ({len(win_logons)} events)",
                "evidence": f"{hostname}: {len(win_logons)} recent Event 4625 failed logon entries",
                "technique_ids": ["T1110.001", "T1078"],
                "recommendation": "Inspect source IPs & targeted accounts in Event 4625 logs; enforce account lockout and MFA.",
            }
        )

    log_hunt_res: dict[str, Any] = {}
    if log_sections:
        with tempfile.TemporaryDirectory(prefix="enixera_sec_bot_snap_") as td:
            tmp_log = Path(td) / f"{hostname}_embedded.log"
            tmp_log.write_text("\n".join(log_sections), encoding="utf-8")
            log_hunt_res = scan_log_paths([tmp_log], enrich_catalog=True, db_path=db_path)
            findings.extend(log_hunt_res.get("findings", []))

    try:
        cov = coverage_matrix(server_profile=prof, db_path=db_path)
    except FileNotFoundError:
        cov = {
            "total_matching_rules": 0,
            "sources": {},
            "top_techniques": [],
            "low_coverage_tactics": [],
        }
    risk = compute_risk_score(findings)
    playbook = build_hardening_playbook(prof, findings, db_path=db_path)

    result: dict[str, Any] = {
        "ok": True,
        "agent": "enixera-sec-bot/0.5.14",
        "analysis_mode": "remote-snapshot-readonly",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "server_profile": prof,
        "risk": risk,
        "host_audit": {
            "host": {
                "hostname": hostname,
                "os": os_str,
                "os_release": str(data.get("release") or data.get("kernel") or ""),
                "server_profile": prof,
            },
            "network": {
                "total_listening": len(listening),
                "public_bind_count": len(public_ports),
                "listening_ports": listening[:60],
            },
        },
        "log_hunt": log_hunt_res,
        "mitre_coverage": {
            "total_matching_rules": cov["total_matching_rules"],
            "sources": cov["sources"],
            "top_techniques": cov["top_techniques"][:10],
            "low_coverage_tactics": cov["low_coverage_tactics"],
        },
        "all_findings": findings,
        "hardening_playbook": playbook,
    }

    if save_report_prefix:
        prefix = Path(save_report_prefix)
        prefix.parent.mkdir(parents=True, exist_ok=True)
        jpath = Path(f"{prefix}.json")
        mpath = Path(f"{prefix}.md")
        jpath.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        mpath.write_text(render_markdown_report(result), encoding="utf-8")
        result["saved_reports"] = {"json": str(jpath), "markdown": str(mpath)}

    return result
