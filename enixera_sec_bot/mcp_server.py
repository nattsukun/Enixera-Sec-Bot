"""Standalone Stdio JSON-RPC 2.0 MCP Server for Enixera-Sec-Bot.

Exposes 10 read-only server security, MITRE ATT&CK rules, REA artifact triage,
Postman-style EnvVault, and Bring-Your-Own-DB (BYODB) tools to any MCP-compatible
AI coding agent or assistant.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .core.agent_engine import run_investigation
from .core.db_adapter import get_db_adapter
from .core.env_vault import EnvVault
from .core.host_audit import audit_local_host
from .core.log_hunter import scan_log_paths
from .core.output_sanitizer import wrap_mcp_output
from .core.rea_bridge import triage_artifact
from .core.rules_db import catalog_stats, coverage_matrix, search_rules
from .core.snapshot_analyzer import analyze_snapshot
from .core.ssh_runner import test_ssh_environment

TOOLS: list[dict[str, Any]] = [
    {
        "name": "secbot_catalog_stats",
        "description": "Return MITRE ATT&CK detection rules catalog counts by source, severity, and tactic.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "secbot_search_rules",
        "description": "Search the local SQLite FTS5 MITRE ATT&CK detection rules catalog.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "tactic": {"type": "string"},
                "technique_id": {"type": "string"},
                "severity": {"type": "string"},
                "server_profile": {"type": "string"},
                "limit": {"type": "integer", "default": 15},
            },
        },
    },
    {
        "name": "secbot_mitre_coverage",
        "description": "Compute MITRE ATT&CK tactic coverage matrix and blind-spot telemetry recommendations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "server_profile": {"type": "string", "default": "linux-server"},
            },
        },
    },
    {
        "name": "secbot_audit_host",
        "description": "Run a read-only security posture audit on the local host.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "server_profile": {"type": "string"},
                "config_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "secbot_analyze_snapshot",
        "description": "Analyze an offline JSON host snapshot exported by a zero-dependency remote collector.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "snapshot": {"type": "object"},
                "server_profile": {"type": "string", "default": "linux-server"},
            },
            "required": ["snapshot"],
        },
    },
    {
        "name": "secbot_scan_logs",
        "description": "Hunt log files or directories for 18 MITRE ATT&CK attack signatures.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}},
                "max_lines_per_file": {"type": "integer", "default": 25000},
            },
            "required": ["paths"],
        },
    },
    {
        "name": "secbot_rea_triage",
        "description": "Statically triage a suspicious binary, JS/Electron bundle, or .NET artifact via REA.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string"},
                "mode": {"type": "string", "default": "auto"},
            },
            "required": ["target_path"],
        },
    },
    {
        "name": "secbot_env_list",
        "description": "List saved Postman-style server environments from the encrypted EnvVault (secrets masked).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "secbot_ssh_test",
        "description": "Run a safe TCP + SSH handshake connectivity check against a saved server environment.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "env_id": {"type": "string"},
                "timeout": {"type": "integer", "default": 8},
            },
            "required": ["env_id"],
        },
    },
    {
        "name": "secbot_db_status",
        "description": "Check health and stored record counts for the configured Bring-Your-Own-DB backend.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "backend": {"type": "string"},
            },
        },
    },
]


def dispatch_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "secbot_catalog_stats":
        return catalog_stats()
    if name == "secbot_search_rules":
        return search_rules(
            query=args.get("query"),
            tactic=args.get("tactic"),
            technique_id=args.get("technique_id"),
            severity=args.get("severity"),
            server_profile=args.get("server_profile"),
            limit=int(args.get("limit", 15)),
        )
    if name == "secbot_mitre_coverage":
        return coverage_matrix(server_profile=str(args.get("server_profile", "linux-server")))
    if name == "secbot_audit_host":
        return audit_local_host(
            config_dir=args.get("config_dir"),
            server_profile=args.get("server_profile"),
        )
    if name == "secbot_analyze_snapshot":
        return analyze_snapshot(
            snapshot=args["snapshot"],
            server_profile=str(args.get("server_profile", "linux-server")),
        )
    if name == "secbot_scan_logs":
        return scan_log_paths(
            paths=list(args.get("paths", [])),
            max_lines_per_file=int(args.get("max_lines_per_file", 25000)),
        )
    if name == "secbot_rea_triage":
        return triage_artifact(
            target_path=str(args["target_path"]),
            mode=str(args.get("mode", "auto")),
        )
    if name == "secbot_env_list":
        return {"ok": True, **EnvVault().list_environments()}
    if name == "secbot_ssh_test":
        return test_ssh_environment(str(args["env_id"]), timeout=int(args.get("timeout", 8)))
    if name == "secbot_db_status":
        return get_db_adapter(args.get("backend")).health()
    if name == "secbot_investigate":
        return run_investigation(
            server_profile=str(args.get("server_profile", "linux-server")),
            config_dir=args.get("config_dir"),
            log_paths=list(args.get("log_paths", [])),
            artifact_path=args.get("artifact_path"),
        )
    raise ValueError(f"Unknown MCP tool: {name}")


def handle_jsonrpc(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "enixera-sec-bot", "version": __version__},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tname = params.get("name", "")
        targs = params.get("arguments") or {}
        try:
            payload = wrap_mcp_output(dispatch_tool(tname, targs), tool_name=tname)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            err_payload = wrap_mcp_output({"ok": False, "error": str(exc)}, tool_name=tname)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_jsonrpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
