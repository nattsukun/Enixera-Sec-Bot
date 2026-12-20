"""Read-only Remote SSH Reachability Probe & Snapshot Collector via EnvVault.

Supports BOTH SSH Key and SSH Password authentication via Paramiko (with TCP
banner probe fallback). Strictly read-only: NEVER mutates remote servers and
NEVER prints or persists raw passwords in output or logs.
"""

from __future__ import annotations

import json
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from enixera_sec_bot.core.env_vault import EnvVault
from enixera_sec_bot.core.snapshot_analyzer import analyze_snapshot

try:
    import paramiko
except ImportError:  # pragma: no cover
    paramiko = None  # type: ignore

# Compact strictly read-only Linux diagnostic snapshot one-liner (zero mutations)
READONLY_LINUX_SNAPSHOT_CMD = (
    "python3 -c \""
    "import glob,json,os,platform,socket,subprocess;"
    "run=lambda c: subprocess.check_output(c,stderr=subprocess.DEVNULL,text=True,timeout=6) if True else '';"
    "srun=lambda c: (lambda: (__import__('builtins'),run(c))[1])();"
    "\" 2>/dev/null || true"
)

READONLY_LINUX_PY = r"""
import glob, json, os, platform, socket, subprocess
def run(cmd, merge_err=False):
    try:
        return subprocess.check_output(cmd, stderr=subprocess.STDOUT if merge_err else subprocess.DEVNULL, text=True, timeout=6)
    except Exception:
        return ""
def rfile(p, n=40000):
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f: return f.read(n)
    except Exception:
        return ""
def tail(paths, lines=150):
    for p in paths:
        if os.path.exists(p):
            out = run(["tail", "-n", str(lines), p])
            if out: return out
    return ""
cids = run(["docker", "ps", "-q"]).split()
docker_txt = run(["docker", "inspect", "--format",
    "{{.Name}} Privileged={{.HostConfig.Privileged}} Network={{.HostConfig.NetworkMode}} Mounts={{range .Mounts}}{{.Source}} {{end}}",
    *cids[:20]]) if cids else ""
snap = {
    "hostname": socket.gethostname(),
    "os": platform.system(),
    "release": platform.release(),
    "ss_listening": run(["ss", "-tuln"]) or run(["netstat", "-tuln"]),
    "ufw_status": run(["ufw", "status"]),
    "sshd_config": rfile("/etc/ssh/sshd_config", 30000),
    "openssh_version": run(["ssh", "-V"], merge_err=True).strip(),
    "nginx_version": run(["nginx", "-v"], merge_err=True).strip(),
    "redis_version": run(["redis-server", "--version"]).strip(),
    "postgres_version": run(["psql", "--version"]).strip(),
    "kube_version": (run(["kubelet", "--version"]) or run(["kubectl", "version", "--client"])).strip(),
    "docker_containers": docker_txt,
    "nginx_config": rfile("/etc/nginx/nginx.conf", 30000),
    "cron_contents": rfile("/etc/crontab", 15000),
    "recent_auth_tail": tail(["/var/log/auth.log", "/var/log/secure"], 150),
    "recent_nginx_tail": tail(["/var/log/nginx/access.log"], 150),
}
print(json.dumps(snap))
""".strip()


def tcp_probe(host: str, port: int, timeout: float = 4.0) -> dict[str, Any]:
    """Read-only TCP reachability & SSH banner check."""
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            sock.settimeout(1.5)
            banner = ""
            try:
                banner = sock.recv(256).decode("utf-8", errors="replace").strip()
            except Exception:
                pass
            return {"reachable": True, "latency_ms": latency_ms, "banner": banner[:160]}
    except Exception as exc:
        return {
            "reachable": False,
            "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
            "error": str(exc),
        }


def _open_paramiko_client(srv: dict[str, Any], timeout: float = 10.0) -> Any:
    if paramiko is None:
        raise RuntimeError("paramiko is not installed. Run: python -m pip install paramiko")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kwargs: dict[str, Any] = {
        "hostname": srv["host"],
        "port": int(srv.get("ssh_port") or 22),
        "username": srv.get("ssh_user") or "root",
        "timeout": timeout,
        "auth_timeout": timeout,
        "banner_timeout": timeout,
        "allow_agent": False,
        "look_for_keys": False,
    }
    if srv.get("auth_type") == "password":
        if not srv.get("ssh_password"):
            raise ValueError("auth_type='password' selected, but ssh_password is empty in environment.")
        connect_kwargs["password"] = srv["ssh_password"]
    else:
        key_path = str(srv.get("ssh_key_path") or "").strip()
        if key_path:
            expanded = str(Path(key_path).expanduser())
            if not Path(expanded).exists():
                raise FileNotFoundError(f"SSH key file not found: {expanded}")
            connect_kwargs["key_filename"] = expanded
        else:
            connect_kwargs["look_for_keys"] = True
            connect_kwargs["allow_agent"] = True

    client.connect(**connect_kwargs)
    return client


def test_ssh_environment(
    env_id: str | None = None,
    vault_dir: str | Path | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Test TCP reachability & read-only SSH authentication for a saved Server Environment."""
    vault = EnvVault(vault_dir)
    env = vault.get_environment(env_id, include_secrets=True)
    srv = env["server"]
    host = str(srv.get("host") or "").strip()
    port = int(srv.get("ssh_port") or 22)
    if not host:
        return {"ok": False, "env_id": env["id"], "error": "Server host is empty."}

    probe = tcp_probe(host, port, timeout=min(timeout, 4.0))
    res: dict[str, Any] = {
        "ok": False,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "env_id": env["id"],
        "env_name": env["name"],
        "host": host,
        "ssh_port": port,
        "ssh_user": srv.get("ssh_user", ""),
        "auth_type": srv.get("auth_type", "key"),
        "paramiko_available": paramiko is not None,
        "tcp_probe": probe,
        "ssh_auth": {"tested": False, "ok": False},
    }

    if not probe["reachable"]:
        res["error"] = f"TCP {host}:{port} unreachable ({probe.get('error', 'timeout')})"
        return res

    if paramiko is None:
        res["ssh_auth"] = {"tested": False, "ok": False, "detail": "TCP reachable; install paramiko for SSH auth check"}
        res["ok"] = True
        return res

    try:
        client = _open_paramiko_client(srv, timeout=timeout)
        try:
            _, stdout, stderr = client.exec_command("hostname && uname -sr 2>/dev/null || ver", timeout=8)
            out = stdout.read().decode("utf-8", errors="replace").strip()
            err = stderr.read().decode("utf-8", errors="replace").strip()
            transport = client.get_transport()
            fp = transport.get_remote_server_key().get_fingerprint().hex() if transport else ""
            res["ssh_auth"] = {
                "tested": True,
                "ok": True,
                "remote_identity": out[:200],
                "stderr": err[:120],
                "host_key_md5": fp,
            }
            res["ok"] = True
        finally:
            client.close()
    except Exception as exc:
        res["ssh_auth"] = {"tested": True, "ok": False, "error": str(exc)}
        res["error"] = str(exc)

    return res


def run_ssh_readonly_audit(
    env_id: str | None = None,
    vault_dir: str | Path | None = None,
    save_report_prefix: str | Path | None = None,
    db_path: str | Path | None = None,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Connect read-only via SSH using saved EnvVault credentials, collect snapshot, and run MITRE analysis."""
    vault = EnvVault(vault_dir)
    env = vault.get_environment(env_id, include_secrets=True)
    srv = env["server"]
    if not srv.get("host"):
        raise ValueError("Server host is empty in the selected environment.")

    client = _open_paramiko_client(srv, timeout=timeout)
    try:
        # Execute read-only Python snapshot collector over stdin (avoids quoting injection)
        stdin, stdout, stderr = client.exec_command("python3 -", timeout=timeout)
        stdin.write(READONLY_LINUX_PY + "\n")
        stdin.flush()
        stdin.channel.shutdown_write()
        out = stdout.read().decode("utf-8", errors="replace").strip()
        err = stderr.read().decode("utf-8", errors="replace").strip()
    finally:
        client.close()

    if not out:
        raise RuntimeError(f"Remote read-only collector returned empty output. stderr={err[:300]}")
    snapshot = json.loads(out)
    return analyze_snapshot(
        snapshot,
        server_profile=srv.get("server_profile") or None,
        save_report_prefix=save_report_prefix,
        db_path=db_path,
    )
