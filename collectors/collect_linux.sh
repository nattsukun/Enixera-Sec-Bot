#!/usr/bin/env bash
# ==============================================================================
# Enixera-Sec-Bot Read-Only Linux VPS / Docker / Nginx Posture & Log Collector (v0.5.6)
# SAFE: Zero system mutations — collects diagnostic JSON snapshot for offline
#       analysis via `enixera-sec-bot audit snapshot <file.json>`.
# Usage:
#   bash enixera_sec_bot_collect_linux.sh [output_path.json]
# ==============================================================================
set -euo pipefail

OUT="${1:-enixera_linux_snapshot_$(hostname -s 2>/dev/null || echo host)_$(date -u +%Y%m%d_%H%M%S).json}"

python3 - "$OUT" <<'PY'
import glob, json, os, platform, socket, subprocess, sys
from datetime import datetime, timezone

def run(cmd, timeout=8, merge_err=False):
    try:
        return subprocess.check_output(
            cmd,
            stderr=subprocess.STDOUT if merge_err else subprocess.DEVNULL,
            text=True,
            timeout=timeout,
        )
    except Exception:
        return ""

def read_safe(path, max_bytes=120000):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(max_bytes)
    except Exception:
        return ""

def tail_safe(paths, lines=250):
    for p in paths:
        if os.path.exists(p):
            out = run(["tail", "-n", str(lines), p])
            if out:
                return out
    return ""

cron_blobs = []
for cf in ["/etc/crontab"] + sorted(glob.glob("/etc/cron.d/*"))[:20]:
    txt = read_safe(cf, 20000)
    if txt:
        cron_blobs.append(f"# {cf}\n{txt}")

docker_inspect = ""
cids = run(["docker", "ps", "-q"]).split()
if cids:
    docker_inspect = run(["docker", "inspect", "--format",
        "{{.Name}} Privileged={{.HostConfig.Privileged}} Network={{.HostConfig.NetworkMode}} Mounts={{range .Mounts}}{{.Source}} {{end}}",
        *cids[:30]])

nginx_cfg = ""
for nf in ["/etc/nginx/nginx.conf"] + sorted(glob.glob("/etc/nginx/sites-enabled/*"))[:10]:
    txt = read_safe(nf, 30000)
    if txt:
        nginx_cfg += f"\n# {nf}\n{txt}"

snap = {
    "schema_version": "enixera_sec_bot-snapshot/v1",
    "collected_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "hostname": socket.gethostname(),
    "os": platform.system(),
    "release": platform.release(),
    "kernel": platform.version(),
    "ss_listening": run(["ss", "-tulnp"]) or run(["ss", "-tuln"]) or run(["netstat", "-tuln"]),
    "ufw_status": run(["ufw", "status", "verbose"]),
    "nft_ruleset": run(["nft", "list", "ruleset"])[:20000],
    "sshd_config": read_safe("/etc/ssh/sshd_config", 40000),
    "openssh_version": run(["ssh", "-V"], merge_err=True).strip(),
    "nginx_version": run(["nginx", "-v"], merge_err=True).strip(),
    "redis_version": run(["redis-server", "--version"]).strip(),
    "postgres_version": run(["psql", "--version"]).strip(),
    "kube_version": (run(["kubelet", "--version"]) or run(["kubectl", "version", "--client"])).strip(),
    "node_version": run(["node", "-v"]).strip(),
    "java_version": run(["java", "-version"], merge_err=True).strip()[:300],
    "cpu_flags": next((line for line in read_safe("/proc/cpuinfo", 16000).splitlines() if line.lower().startswith("flags")), "")[:500],
    "php_version": run(["php", "-v"]).strip()[:200],
    "php_ini": "\n".join(line for line in run(["php", "-i"]).splitlines() if "opcache.jit" in line.lower())[:500],
    "apache_modules": (run(["apache2ctl", "-M"], merge_err=True) or run(["httpd", "-M"], merge_err=True))[:4000],
    "docker_containers": docker_inspect,
    "nginx_config": nginx_cfg[:60000],
    "cron_contents": "\n".join(cron_blobs)[:40000],
    "systemd_running": run(["systemctl", "list-units", "--type=service", "--state=running", "--no-pager"])[:30000],
    "recent_auth_tail": tail_safe(["/var/log/auth.log", "/var/log/secure"], 250),
    "recent_nginx_tail": tail_safe(["/var/log/nginx/access.log", "/var/log/nginx/error.log"], 250),
    "recent_audit_tail": tail_safe(["/var/log/audit/audit.log"], 200),
}

with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(snap, fh, indent=2, ensure_ascii=False)
print(f"[Enixera-Sec-Bot] Read-only Linux snapshot written to: {sys.argv[1]}")
PY
