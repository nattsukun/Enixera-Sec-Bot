"""Scheduled Read-Only Scan Runner for Enixera-Sec-Bot (100% standalone BYODB).

Runs a read-only host audit, computes risk-score deltas against the previous run,
writes versioned reports (`*_v1.json` / `*_v1.md`, never overwriting prior versions),
persists results via `get_db_adapter()`, and optionally triggers webhook alerts.
"""

from __future__ import annotations

import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .agent_engine import run_investigation
from .db_adapter import dispatch_webhook_alert, get_db_adapter


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_reports_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "reports" / "scheduled"


def _next_versioned_prefix(out_dir: Path, stem: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    v = 1
    while (out_dir / f"{stem}_v{v}.json").exists() or (out_dir / f"{stem}_v{v}.md").exists():
        v += 1
    return out_dir / f"{stem}_v{v}"


def _load_previous_snapshot(state_file: Path) -> dict[str, Any] | None:
    if not state_file.exists():
        return None
    try:
        return json.loads(state_file.read_text(encoding="utf-8"))
    except Exception:
        return None


def compute_delta(current: dict[str, Any], previous: dict[str, Any] | None) -> dict[str, Any]:
    """Compare current scan findings against previous baseline."""
    cur_score = int(current.get("risk", {}).get("risk_score", 0))
    cur_ids = {f"{f.get('id')}:{f.get('title')}" for f in current.get("findings", [])}
    if not previous:
        return {
            "has_previous": False,
            "risk_delta": 0,
            "new_findings": len(cur_ids),
            "resolved_findings": 0,
        }
    prev_score = int(previous.get("risk_score", 0))
    prev_ids = set(previous.get("finding_keys", []))
    return {
        "has_previous": True,
        "previous_risk_score": prev_score,
        "risk_delta": cur_score - prev_score,
        "new_findings": len(cur_ids - prev_ids),
        "resolved_findings": len(prev_ids - cur_ids),
    }


def run_scheduled_scan(
    server_profile: str | None = None,
    config_dir: str | Path | None = None,
    log_paths: list[str] | None = None,
    out_dir: str | Path | None = None,
    db_path: str | Path | None = None,
    persist_db: bool = True,
    send_webhook: bool = False,
) -> dict[str, Any]:
    """Execute one scheduled read-only scan with delta tracking and BYODB persistence."""
    profile = server_profile or ("windows-server" if platform.system().lower().startswith("win") else "linux-server")
    reports_dir = Path(out_dir) if out_dir else default_reports_dir()
    reports_dir.mkdir(parents=True, exist_ok=True)

    date_tag = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    prefix = _next_versioned_prefix(reports_dir, f"scheduled_{profile}_{date_tag}")

    result = run_investigation(
        server_profile=profile,
        include_host_audit=True,
        config_dir=config_dir,
        log_paths=log_paths or [],
        artifact_path=None,
        save_report_prefix=str(prefix),
        db_path=db_path,
    )

    state_file = reports_dir / f"last_state_{profile}.json"
    prev = _load_previous_snapshot(state_file)
    delta = compute_delta(result, prev)

    hostname = result.get("host_audit", {}).get("host", {}).get("hostname") or platform.node() or "localhost"
    risk = result.get("risk", {})
    findings = result.get("findings", [])

    # Save baseline state for next delta check
    state_payload = {
        "updated_at": _utc_now(),
        "hostname": hostname,
        "server_profile": profile,
        "risk_score": int(risk.get("risk_score", 0)),
        "grade": risk.get("grade", "A"),
        "finding_keys": sorted({f"{f.get('id')}:{f.get('title')}" for f in findings}),
    }
    state_file.write_text(json.dumps(state_payload, indent=2), encoding="utf-8")

    scan_summary = {
        "scan_id": prefix.name,
        "hostname": hostname,
        "server_profile": profile,
        "risk_score": int(risk.get("risk_score", 0)),
        "grade": risk.get("grade", "A"),
        "risk_delta": int(delta.get("risk_delta", 0)),
        "findings_count": len(findings),
        "severity_counts": risk.get("severity_counts", {}),
        "timestamp_utc": _utc_now(),
    }

    db_res: dict[str, Any] = {"skipped": True}
    if persist_db:
        try:
            db_res = get_db_adapter().save_scan(scan_summary, findings)
        except Exception as exc:
            db_res = {"ok": False, "error": str(exc)}

    webhook_res: dict[str, Any] = {"skipped": True}
    if send_webhook:
        high_or_crit = [f for f in findings if str(f.get("severity", "")).lower() in ("critical", "high")]
        if high_or_crit or delta.get("risk_delta", 0) > 0:
            webhook_res = dispatch_webhook_alert("secbot.scheduled_scan", {**scan_summary, "delta": delta})

    return {
        "ok": True,
        "scan_summary": scan_summary,
        "delta": delta,
        "report_prefix": str(prefix),
        "db_persistence": db_res,
        "webhook": webhook_res,
        "result": result,
    }
