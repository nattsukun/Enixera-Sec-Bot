"""Enixera-Sec-Bot Click CLI entrypoint (`enixera-sec-bot`).

Standalone, agent-native AI server security CLI combining:
  - 12,000+ MITRE ATT&CK Detection Rules SQLite FTS5 catalog
  - Read-only host posture auditing & 18-signature log threat hunting
  - Postman-style Fernet-encrypted Server / SSH / Password / Env Vault
  - Reverse Engineer Anything (REA) static artifact triage
  - Pluggable Bring-Your-Own-DB (BYODB) adapters (SQLite / PostgreSQL / HTTP-NoSQL / Webhook)
  - Real-time Dark-Luxury SOC Console (`enixera-sec-bot dashboard`)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click

from . import __version__
from .core.agent_engine import run_investigation
from .core.db_adapter import dispatch_webhook_alert, get_db_adapter
from .core.env_vault import EnvVault
from .core.host_audit import audit_local_host, generate_remote_audit_script
from .core.log_hunter import scan_log_paths
from .core.rea_bridge import rea_status, triage_artifact
from .core.rules_db import (
    SERVER_PROFILES,
    catalog_stats,
    coverage_matrix,
    fetch_upstream_rule_source,
    get_rule,
    ingest_xlsx,
    search_rules,
)
from .core.scheduler_runner import run_scheduled_scan
from .core.snapshot_analyzer import analyze_snapshot
from .core.ssh_runner import run_ssh_readonly_audit, test_ssh_environment
from .core.telemetry import RealTimeTelemetryCollector


def _emit(payload: Any, as_json: bool) -> None:
    if as_json:
        click.echo(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    if isinstance(payload, dict):
        click.echo(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        click.echo(str(payload))


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON output for automation/agents.")
@click.option("--db-path", type=str, default=None, help="Override path to MITRE rules SQLite database.")
@click.version_option(version=__version__, prog_name="enixera-sec-bot")
@click.pass_context
def cli(ctx: click.Context, as_json: bool, db_path: str | None) -> None:
    """Enixera-Sec-Bot — Standalone AI Server Security CLI, MCP Server & SOC Console."""
    ctx.ensure_object(dict)
    ctx.obj["as_json"] = as_json
    ctx.obj["db_path"] = db_path


# ---------------------------------------------------------------------------
# rules group
# ---------------------------------------------------------------------------
@cli.group()
def rules() -> None:
    """Ingest, search, and analyze the MITRE ATT&CK Detection Rules catalog."""


@rules.command("ingest")
@click.option("--xlsx", type=str, default=None, help="Path to local Rulehound MITRE ATT&CK .xlsx workbook.")
@click.pass_context
def rules_ingest(ctx: click.Context, xlsx: str | None) -> None:
    """Build or rebuild the local SQLite FTS5 rules catalog from an .xlsx workbook."""
    res = ingest_xlsx(xlsx_path=xlsx, db_path=ctx.obj["db_path"])
    _emit(res, ctx.obj["as_json"])


@rules.command("stats")
@click.pass_context
def rules_stats(ctx: click.Context) -> None:
    """Show catalog counts by source, severity, tactic, and platform."""
    _emit(catalog_stats(db_path=ctx.obj["db_path"]), ctx.obj["as_json"])


@rules.command("search")
@click.option("--query", "-q", type=str, default=None, help="Full-text search query (FTS5).")
@click.option("--tactic", type=str, default=None, help="Filter by MITRE tactic name.")
@click.option("--technique", type=str, default=None, help="Filter by MITRE technique ID (e.g. T1059).")
@click.option("--severity", type=str, default=None, help="Exact severity filter (critical/high/medium/low).")
@click.option("--min-severity", type=str, default=None, help="Minimum severity threshold.")
@click.option("--source", type=str, default=None, help="Rule source (Sigma, Elastic, Splunk, etc.).")
@click.option("--profile", type=str, default=None, help="Server profile filter (linux-server, windows-server, container-k8s, web-api).")
@click.option("--limit", type=int, default=20, show_default=True)
@click.pass_context
def rules_search(
    ctx: click.Context,
    query: str | None,
    tactic: str | None,
    technique: str | None,
    severity: str | None,
    min_severity: str | None,
    source: str | None,
    profile: str | None,
    limit: int,
) -> None:
    """Search the local MITRE ATT&CK SQLite FTS5 catalog."""
    res = search_rules(
        query=query,
        tactic=tactic,
        technique_id=technique,
        severity=severity,
        min_severity=min_severity,
        source=source,
        server_profile=profile,
        limit=limit,
        db_path=ctx.obj["db_path"],
    )
    _emit(res, ctx.obj["as_json"])


@rules.command("show")
@click.argument("rule_id", type=int)
@click.option("--fetch-source", is_flag=True, help="Also fetch raw upstream rule YAML/TOML from GitHub.")
@click.pass_context
def rules_show(ctx: click.Context, rule_id: int, fetch_source: bool) -> None:
    """Show details for a single catalog rule by numeric ID."""
    rule = get_rule(rule_id, db_path=ctx.obj["db_path"])
    if not rule:
        _emit({"ok": False, "error": f"Rule {rule_id} not found"}, ctx.obj["as_json"])
        sys.exit(1)
    if fetch_source:
        rule["upstream"] = fetch_upstream_rule_source(rule_id, db_path=ctx.obj["db_path"])
    _emit(rule, ctx.obj["as_json"])


@rules.command("coverage")
@click.option(
    "--profile",
    type=click.Choice(sorted(SERVER_PROFILES.keys())),
    default="linux-server",
    show_default=True,
)
@click.pass_context
def rules_coverage(ctx: click.Context, profile: str) -> None:
    """Compute MITRE tactic coverage and blind-spot telemetry guidance for a server profile."""
    _emit(coverage_matrix(server_profile=profile, db_path=ctx.obj["db_path"]), ctx.obj["as_json"])


# ---------------------------------------------------------------------------
# audit / hunt / rea / agent
# ---------------------------------------------------------------------------
@cli.group()
def audit() -> None:
    """Read-only host posture & offline snapshot auditing."""


@audit.command("host")
@click.option("--profile", type=str, default=None, help="Target server profile (linux-server, windows-server, etc.).")
@click.option("--config-dir", type=str, default=None, help="Optional directory containing sshd_config / nginx / docker-compose.")
@click.option("--save-db", is_flag=True, help="Persist scan summary to your configured BYODB backend.")
@click.pass_context
def audit_host_cmd(ctx: click.Context, profile: str | None, config_dir: str | None, save_db: bool) -> None:
    """Run a non-destructive read-only posture audit on the local host."""
    res = audit_local_host(config_dir=config_dir, server_profile=profile)
    if save_db:
        res["db_sync"] = get_db_adapter().save_scan(
            {
                "hostname": res.get("host", {}).get("hostname", "localhost"),
                "server_profile": res.get("server_profile", profile or "linux-server"),
                "risk_score": res.get("risk", {}).get("risk_score", 0),
                "grade": res.get("risk", {}).get("grade", "A"),
                "findings_count": len(res.get("findings", [])),
                "severity_counts": res.get("risk", {}).get("severity_counts", {}),
            },
            res.get("findings", []),
        )
    _emit(res, ctx.obj["as_json"])


@audit.command("snapshot")
@click.argument("snapshot_json", type=click.Path(exists=True))
@click.option("--profile", type=str, default="linux-server", show_default=True)
@click.option("--save-prefix", type=str, default=None, help="Optional prefix for JSON/MD report files.")
@click.pass_context
def audit_snapshot_cmd(ctx: click.Context, snapshot_json: str, profile: str, save_prefix: str | None) -> None:
    """Analyze a remote zero-dependency collector JSON snapshot offline."""
    data = json.loads(Path(snapshot_json).read_text(encoding="utf-8-sig"))
    res = analyze_snapshot(data, server_profile=profile, save_report_prefix=save_prefix, db_path=ctx.obj["db_path"])
    _emit(res, ctx.obj["as_json"])


@audit.command("remote-script")
@click.option("--os", "os_type", type=click.Choice(["linux", "windows"]), default="linux", show_default=True)
def audit_remote_script(os_type: str) -> None:
    """Print a zero-dependency read-only collector script for remote servers."""
    click.echo(generate_remote_audit_script(os_type))


@cli.command("hunt")
@click.argument("paths", nargs=-1, required=True)
@click.option("--max-lines", type=int, default=50000, show_default=True)
@click.option("--no-enrich", is_flag=True, help="Skip MITRE catalog enrichment.")
@click.pass_context
def hunt_cmd(ctx: click.Context, paths: tuple[str, ...], max_lines: int, no_enrich: bool) -> None:
    """Hunt log files or directories for 18 MITRE ATT&CK attack signatures."""
    res = scan_log_paths(
        paths=list(paths),
        max_lines_per_file=max_lines,
        enrich_catalog=not no_enrich,
        db_path=ctx.obj["db_path"],
    )
    _emit(res, ctx.obj["as_json"])


@cli.group()
def rea() -> None:
    """Reverse Engineer Anything (morluto/rea) static artifact triage."""


@rea.command("status")
@click.pass_context
def rea_status_cmd(ctx: click.Context) -> None:
    """Check whether morluto/rea CLI is installed and available."""
    _emit(rea_status(), ctx.obj["as_json"])


@rea.command("triage")
@click.argument("target_path", type=click.Path(exists=True))
@click.option("--mode", type=click.Choice(["auto", "binary", "js", "managed"]), default="auto", show_default=True)
@click.pass_context
def rea_triage_cmd(ctx: click.Context, target_path: str, mode: str) -> None:
    """Statically triage a suspicious binary, JS/Electron bundle, or .NET assembly."""
    _emit(triage_artifact(target_path, mode=mode, db_path=ctx.obj["db_path"]), ctx.obj["as_json"])


@cli.command("investigate")
@click.option("--profile", type=str, default="linux-server", show_default=True)
@click.option("--config-dir", type=str, default=None)
@click.option("--log", "log_paths", multiple=True, help="Log file or directory to hunt (repeatable).")
@click.option("--artifact", type=str, default=None, help="Optional suspicious artifact for REA static triage.")
@click.option("--save-prefix", type=str, default=None, help="Optional file prefix to write JSON + Markdown reports.")
@click.pass_context
def investigate_cmd(
    ctx: click.Context,
    profile: str,
    config_dir: str | None,
    log_paths: tuple[str, ...],
    artifact: str | None,
    save_prefix: str | None,
) -> None:
    """Run a full AI defensive investigation (Host Audit + Log Hunt + REA Triage + Hardening Playbook)."""
    res = run_investigation(
        server_profile=profile,
        include_host_audit=True,
        config_dir=config_dir,
        log_paths=list(log_paths),
        artifact_path=artifact,
        save_report_prefix=save_prefix,
        db_path=ctx.obj["db_path"],
    )
    _emit(res, ctx.obj["as_json"])


# ---------------------------------------------------------------------------
# env group (Postman-style Server / SSH / Password / Env Vault)
# ---------------------------------------------------------------------------
@cli.group()
def env() -> None:
    """Manage encrypted Postman-style Server, SSH, Password, and Env Variable profiles."""


@env.command("list")
@click.pass_context
def env_list(ctx: click.Context) -> None:
    """List saved server environments (secrets masked)."""
    vault = EnvVault()
    _emit({"ok": True, **vault.list_environments()}, ctx.obj["as_json"])


@env.command("set")
@click.option("--name", required=True, help="Friendly environment name (e.g. Prod-API-01).")
@click.option("--host", required=True, help="Server hostname or IP address.")
@click.option("--port", type=int, default=22, show_default=True)
@click.option("--user", "ssh_user", default="ubuntu", show_default=True)
@click.option("--auth-type", type=click.Choice(["key", "password"]), default="key", show_default=True)
@click.option("--password", default="", help="SSH password (encrypted at rest via Fernet).")
@click.option("--key-path", default="", help="Path to private SSH key.")
@click.option("--profile", default="linux-server", show_default=True)
@click.option("--os-type", type=click.Choice(["linux", "windows"]), default="linux", show_default=True)
@click.option("--var", "extra_vars", multiple=True, help="Environment variable in KEY=VALUE format (repeatable).")
@click.option("--secret-var", "secret_vars", multiple=True, help="Secret env variable in KEY=VALUE format (masked).")
@click.option("--activate", is_flag=True, help="Set this environment as active.")
@click.pass_context
def env_set(
    ctx: click.Context,
    name: str,
    host: str,
    port: int,
    ssh_user: str,
    auth_type: str,
    password: str,
    key_path: str,
    profile: str,
    os_type: str,
    extra_vars: tuple[str, ...],
    secret_vars: tuple[str, ...],
    activate: bool,
) -> None:
    """Create or update an encrypted server environment profile."""
    variables: list[dict[str, Any]] = []
    for item in extra_vars:
        if "=" in item:
            k, v = item.split("=", 1)
            variables.append({"key": k.strip(), "value": v.strip(), "type": "default", "enabled": True})
    for item in secret_vars:
        if "=" in item:
            k, v = item.split("=", 1)
            variables.append({"key": k.strip(), "value": v.strip(), "type": "secret", "enabled": True})

    vault = EnvVault()
    saved = vault.upsert_environment(
        {
            "name": name,
            "server": {
                "host": host,
                "ssh_port": port,
                "ssh_user": ssh_user,
                "auth_type": auth_type,
                "ssh_password": password,
                "ssh_key_path": key_path,
                "server_profile": profile,
                "os_type": os_type,
            },
            "variables": variables,
            "set_active": activate,
        }
    )
    _emit({"ok": True, "environment": saved}, ctx.obj["as_json"])


@env.command("test")
@click.argument("env_id")
@click.option("--timeout", type=int, default=8, show_default=True)
@click.pass_context
def env_test(ctx: click.Context, env_id: str, timeout: int) -> None:
    """Run a safe TCP + SSH handshake connectivity probe for an environment."""
    _emit(test_ssh_environment(env_id, timeout=timeout), ctx.obj["as_json"])


@env.command("audit-ssh")
@click.argument("env_id")
@click.option("--save-prefix", type=str, default=None)
@click.pass_context
def env_audit_ssh(ctx: click.Context, env_id: str, save_prefix: str | None) -> None:
    """Execute a read-only remote security audit over SSH for a saved environment."""
    res = run_ssh_readonly_audit(env_id, save_report_prefix=save_prefix, db_path=ctx.obj["db_path"])
    _emit(res, ctx.obj["as_json"])


@env.command("export-postman")
@click.argument("env_id")
@click.option("--out", type=click.Path(), default=None, help="Output file path for Postman Environment JSON.")
@click.option("--include-secrets", is_flag=True, help="Include decrypted secrets (use with caution).")
@click.pass_context
def env_export_postman(ctx: click.Context, env_id: str, out: str | None, include_secrets: bool) -> None:
    """Export an environment to standard Postman v2.1 Environment JSON."""
    vault = EnvVault()
    doc = vault.export_postman_environment(env_id, redact_secrets=not include_secrets)
    if out:
        Path(out).write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
        _emit({"ok": True, "exported_to": out}, ctx.obj["as_json"])
    else:
        _emit(doc, True)


@env.command("import-postman")
@click.argument("postman_json", type=click.Path(exists=True))
@click.pass_context
def env_import_postman(ctx: click.Context, postman_json: str) -> None:
    """Import a Postman Environment JSON file into the encrypted EnvVault."""
    vault = EnvVault()
    raw = json.loads(Path(postman_json).read_text(encoding="utf-8-sig"))
    saved = vault.import_postman_environment(raw)
    _emit({"ok": True, "imported": saved}, ctx.obj["as_json"])


# ---------------------------------------------------------------------------
# db group (Bring-Your-Own-DB BYODB)
# ---------------------------------------------------------------------------
@cli.group()
def db() -> None:
    """Manage and inspect your Bring-Your-Own-DB (BYODB) storage backend."""


@db.command("status")
@click.option("--backend", type=str, default=None, help="Override ENIXERA_DB_BACKEND (sqlite, postgres, http-nosql).")
@click.pass_context
def db_status(ctx: click.Context, backend: str | None) -> None:
    """Check connectivity and table/document counts for your configured DB."""
    adapter = get_db_adapter(backend)
    _emit(adapter.health(), ctx.obj["as_json"])


@db.command("sync-servers")
@click.option("--backend", type=str, default=None)
@click.pass_context
def db_sync_servers(ctx: click.Context, backend: str | None) -> None:
    """Sync masked server environment metadata (NEVER plaintext secrets) to your DB."""
    adapter = get_db_adapter(backend)
    vault = EnvVault()
    synced = []
    for item in vault.list_environments().get("environments", []):
        srv = item.get("server") or {}
        meta = {
            "env_id": item["id"],
            "name": item["name"],
            "active": item.get("active", False),
            "host": srv.get("host", ""),
            "ssh_port": srv.get("ssh_port", 22),
            "ssh_user": srv.get("ssh_user", "root"),
            "auth_type": srv.get("auth_type", "key"),
            "server_profile": srv.get("server_profile", "linux-server"),
            "os_type": srv.get("os_type", "linux"),
        }
        r = adapter.save_server(meta)
        synced.append({"env_id": item["id"], "name": item["name"], "ok": bool(r.get("ok"))})
    _emit({"ok": True, "backend": adapter.backend_name, "synced": synced}, ctx.obj["as_json"])


@db.command("test-webhook")
@click.pass_context
def db_test_webhook(ctx: click.Context) -> None:
    """Send a test JSON event to ENIXERA_ALERT_WEBHOOK_URL."""
    res = dispatch_webhook_alert("secbot.test", {"message": "Enixera-Sec-Bot webhook connectivity check"})
    _emit(res, ctx.obj["as_json"])


# ---------------------------------------------------------------------------
# schedule / telemetry / dashboard
# ---------------------------------------------------------------------------
@cli.command("schedule-run")
@click.option("--profile", type=str, default=None)
@click.option("--config-dir", type=str, default=None)
@click.option("--log", "log_paths", multiple=True)
@click.option("--out-dir", type=str, default=None)
@click.option("--webhook", is_flag=True, help="Send webhook alert on High/Critical findings or risk increase.")
@click.pass_context
def schedule_run_cmd(
    ctx: click.Context,
    profile: str | None,
    config_dir: str | None,
    log_paths: tuple[str, ...],
    out_dir: str | None,
    webhook: bool,
) -> None:
    """Run a versioned scheduled audit with risk-delta tracking and BYODB persistence."""
    res = run_scheduled_scan(
        server_profile=profile,
        config_dir=config_dir,
        log_paths=list(log_paths),
        out_dir=out_dir,
        db_path=ctx.obj["db_path"],
        persist_db=True,
        send_webhook=webhook,
    )
    _emit(res, ctx.obj["as_json"])


@cli.command("telemetry")
@click.pass_context
def telemetry_cmd(ctx: click.Context) -> None:
    """Sample live host CPU, memory, disk, network, and listening-port telemetry."""
    collector = RealTimeTelemetryCollector()
    _emit(collector.sample_once(), ctx.obj["as_json"])


@cli.command("dashboard")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", type=int, default=4788, show_default=True)
@click.option("--watch-log", "watch_logs", multiple=True, help="Log path to tail in real time.")
@click.pass_context
def dashboard_cmd(ctx: click.Context, host: str, port: int, watch_logs: tuple[str, ...]) -> None:
    """Launch the standalone Real-Time Dark-Luxury SOC Console."""
    from .web_console import run_console

    run_console(host=host, port=port, watch_logs=list(watch_logs), db_path=ctx.obj["db_path"])


def main() -> None:
    cli(obj={})


if __name__ == "__main__":
    main()
