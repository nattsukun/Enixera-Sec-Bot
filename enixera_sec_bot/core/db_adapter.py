"""Pluggable Bring-Your-Own-DB (BYODB) storage adapter for Enixera-Sec-Bot.

Supports 4 standalone backends selected via `ENIXERA_DB_BACKEND`:
  1. `sqlite`     (default, zero-config local SQLite WAL database)
  2. `postgres`   (connect your own PostgreSQL / Supabase via `DATABASE_URL`)
  3. `http-nosql` (connect any REST / NoSQL HTTP API via `ENIXERA_DB_HTTP_URL`)
  4. `webhook`    (stateless JSON POST webhook sink via `ENIXERA_ALERT_WEBHOOK_URL`)

SECURITY INVARIANT:
  Plaintext SSH passwords and secret EnvVault variables are NEVER passed to or
  persisted in any external DB adapter. Only masked server metadata is stored.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_state_db() -> Path:
    env_p = os.environ.get("ENIXERA_STATE_DB", "").strip()
    if env_p:
        return Path(env_p)
    return Path(__file__).resolve().parents[2] / "data" / "enixera_state.db"


def _http_post_json(
    url: str,
    payload: dict[str, Any],
    method: str = "POST",
    headers: dict[str, str] | None = None,
    timeout: int = 8,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {"ok": True}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, {"ok": False, "error": body[:240]}
    except Exception as exc:
        return 0, {"ok": False, "error": str(exc)}


class BaseDbAdapter:
    backend_name = "base"

    def health(self) -> dict[str, Any]:
        raise NotImplementedError

    def save_server(self, server_meta: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def save_scan(self, scan_summary: dict[str, Any], findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        raise NotImplementedError

    def save_alert(self, alert: dict[str, Any], host_label: str = "localhost") -> dict[str, Any]:
        raise NotImplementedError

    def list_scans(self, limit: int = 20) -> list[dict[str, Any]]:
        return []

    def list_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        return []


class SqliteDbAdapter(BaseDbAdapter):
    """Zero-config local SQLite WAL adapter (default standalone mode)."""

    backend_name = "sqlite"

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else _default_state_db()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(str(self.db_path))
        c.row_factory = sqlite3.Row
        return c

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS secbot_servers (
                    env_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    host TEXT NOT NULL DEFAULT '',
                    ssh_port INTEGER NOT NULL DEFAULT 22,
                    ssh_user TEXT NOT NULL DEFAULT 'root',
                    auth_type TEXT NOT NULL DEFAULT 'key',
                    server_profile TEXT NOT NULL DEFAULT 'linux-server',
                    os_type TEXT NOT NULL DEFAULT 'linux',
                    active INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS secbot_scans (
                    scan_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    server_profile TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    grade TEXT NOT NULL,
                    risk_delta INTEGER NOT NULL DEFAULT 0,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    severity_counts_json TEXT NOT NULL DEFAULT '{}',
                    scanned_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS secbot_alerts (
                    alert_id TEXT PRIMARY KEY,
                    alert_code TEXT NOT NULL,
                    host TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    tactic TEXT NOT NULL DEFAULT 'detection',
                    title TEXT NOT NULL,
                    technique_ids_json TEXT NOT NULL DEFAULT '[]',
                    evidence TEXT NOT NULL DEFAULT '',
                    recommendation TEXT NOT NULL DEFAULT '',
                    detected_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_scans_time ON secbot_scans(scanned_at DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_sev ON secbot_alerts(severity, detected_at DESC);
                """
            )

    def health(self) -> dict[str, Any]:
        with self._conn() as conn:
            servers = conn.execute("SELECT COUNT(*) FROM secbot_servers").fetchone()[0]
            scans = conn.execute("SELECT COUNT(*) FROM secbot_scans").fetchone()[0]
            alerts = conn.execute("SELECT COUNT(*) FROM secbot_alerts").fetchone()[0]
        return {
            "ok": True,
            "backend": self.backend_name,
            "target": str(self.db_path),
            "counts": {"servers": servers, "scans": scans, "alerts": alerts},
        }

    def save_server(self, server_meta: dict[str, Any]) -> dict[str, Any]:
        now = _utc_now()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO secbot_servers (env_id, name, host, ssh_port, ssh_user, auth_type, server_profile, os_type, active, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(env_id) DO UPDATE SET
                    name=excluded.name, host=excluded.host, ssh_port=excluded.ssh_port,
                    ssh_user=excluded.ssh_user, auth_type=excluded.auth_type,
                    server_profile=excluded.server_profile, os_type=excluded.os_type,
                    active=excluded.active, updated_at=excluded.updated_at
                """,
                (
                    str(server_meta.get("env_id") or server_meta.get("id")),
                    str(server_meta.get("name") or ""),
                    str(server_meta.get("host") or ""),
                    int(server_meta.get("ssh_port") or 22),
                    str(server_meta.get("ssh_user") or "root"),
                    str(server_meta.get("auth_type") or "key"),
                    str(server_meta.get("server_profile") or "linux-server"),
                    str(server_meta.get("os_type") or "linux"),
                    1 if server_meta.get("active") else 0,
                    now,
                ),
            )
        return {"ok": True, "backend": self.backend_name, "env_id": server_meta.get("env_id") or server_meta.get("id")}

    def save_alert(self, alert: dict[str, Any], host_label: str = "localhost") -> dict[str, Any]:
        raw_key = f"{host_label}|{alert.get('id','')}|{alert.get('title','')}|{alert.get('evidence','')[:80]}"
        aid = "alert_" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO secbot_alerts (alert_id, alert_code, host, severity, tactic, title, technique_ids_json, evidence, recommendation, detected_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET detected_at=excluded.detected_at
                """,
                (
                    aid,
                    str(alert.get("id") or "SECBOT"),
                    host_label,
                    str(alert.get("severity") or "medium").lower(),
                    str(alert.get("tactic") or alert.get("category") or "detection"),
                    str(alert.get("title") or ""),
                    json.dumps(alert.get("technique_ids") or []),
                    str(alert.get("evidence") or "")[:300],
                    str(alert.get("recommendation") or "")[:300],
                    str(alert.get("timestamp_utc") or _utc_now()),
                ),
            )
        return {"ok": True, "backend": self.backend_name, "alert_id": aid}

    def save_scan(self, scan_summary: dict[str, Any], findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        sid = str(scan_summary.get("scan_id") or f"scan_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}")
        host = str(scan_summary.get("hostname") or "localhost")
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO secbot_scans (scan_id, hostname, server_profile, risk_score, grade, risk_delta, findings_count, severity_counts_json, scanned_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    risk_score=excluded.risk_score, grade=excluded.grade,
                    findings_count=excluded.findings_count, scanned_at=excluded.scanned_at
                """,
                (
                    sid,
                    host,
                    str(scan_summary.get("server_profile") or "linux-server"),
                    int(scan_summary.get("risk_score", 0)),
                    str(scan_summary.get("grade") or "A"),
                    int(scan_summary.get("risk_delta", 0)),
                    int(scan_summary.get("findings_count", len(findings or []))),
                    json.dumps(scan_summary.get("severity_counts") or {}),
                    str(scan_summary.get("timestamp_utc") or _utc_now()),
                ),
            )
        saved_alerts = 0
        for f in (findings or [])[:30]:
            if self.save_alert(f, host_label=host)["ok"]:
                saved_alerts += 1
        return {"ok": True, "backend": self.backend_name, "scan_id": sid, "alerts_saved": saved_alerts}

    def list_scans(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM secbot_scans ORDER BY scanned_at DESC LIMIT ?", (limit,)).fetchall()
        return [
            {
                **dict(r),
                "severity_counts": json.loads(r["severity_counts_json"] or "{}"),
            }
            for r in rows
        ]

    def list_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM secbot_alerts ORDER BY detected_at DESC LIMIT ?", (limit,)).fetchall()
        return [
            {
                **dict(r),
                "technique_ids": json.loads(r["technique_ids_json"] or "[]"),
            }
            for r in rows
        ]


class HttpNoSqlDbAdapter(BaseDbAdapter):
    """Generic REST / NoSQL HTTP API adapter (`ENIXERA_DB_HTTP_URL`)."""

    backend_name = "http-nosql"

    def __init__(self, base_url: str | None = None, token: str | None = None) -> None:
        self.base_url = (base_url or os.environ.get("ENIXERA_DB_HTTP_URL") or "").strip().rstrip("/")
        self.token = (token or os.environ.get("ENIXERA_DB_HTTP_TOKEN") or "").strip()

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def health(self) -> dict[str, Any]:
        if not self.base_url:
            return {"ok": False, "backend": self.backend_name, "error": "ENIXERA_DB_HTTP_URL is not configured"}
        req = urllib.request.Request(f"{self.base_url}/health", headers=self._headers())
        try:
            with urllib.request.urlopen(req, timeout=6) as resp:
                return {"ok": resp.status == 200, "backend": self.backend_name, "target": self.base_url}
        except Exception as exc:
            return {"ok": False, "backend": self.backend_name, "target": self.base_url, "error": str(exc)}

    def _put_doc(self, col: str, doc_id: str, doc: dict[str, Any]) -> dict[str, Any]:
        if not self.base_url:
            return {"ok": False, "error": "ENIXERA_DB_HTTP_URL not configured"}
        c = urllib.parse.quote(col, safe="")
        d = urllib.parse.quote(doc_id, safe="")
        status, body = _http_post_json(f"{self.base_url}/col/{c}/{d}", {"doc": doc}, method="PUT", headers=self._headers())
        return {"ok": status in (200, 201), "status": status, "body": body}

    def save_server(self, server_meta: dict[str, Any]) -> dict[str, Any]:
        safe = {k: v for k, v in server_meta.items() if "password" not in k.lower() and "secret" not in k.lower()}
        return self._put_doc("secbot_servers", str(safe.get("env_id") or safe.get("id")), safe)

    def save_alert(self, alert: dict[str, Any], host_label: str = "localhost") -> dict[str, Any]:
        raw_key = f"{host_label}|{alert.get('id','')}|{alert.get('title','')}|{alert.get('evidence','')[:80]}"
        aid = "alert_" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]
        return self._put_doc("secbot_alerts", aid, {"host": host_label, **alert})

    def save_scan(self, scan_summary: dict[str, Any], findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        sid = str(scan_summary.get("scan_id") or f"scan_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}")
        r = self._put_doc("secbot_scans", sid, scan_summary)
        for f in (findings or [])[:25]:
            self.save_alert(f, host_label=str(scan_summary.get("hostname") or "localhost"))
        return r


class PostgresDbAdapter(BaseDbAdapter):
    """Connect your own PostgreSQL / Supabase database via `DATABASE_URL` (`pip install psycopg[binary]`)."""

    backend_name = "postgres"

    def __init__(self, dsn: str | None = None) -> None:
        self.dsn = (dsn or os.environ.get("DATABASE_URL") or "").strip()

    def _connect(self) -> Any:
        if not self.dsn:
            raise RuntimeError("DATABASE_URL is not configured for ENIXERA_DB_BACKEND=postgres")
        try:
            import psycopg  # type: ignore
        except ImportError as exc:
            raise RuntimeError("Install PostgreSQL driver: pip install 'enixera-sec-bot[postgres]'") from exc
        return psycopg.connect(self.dsn)

    def health(self) -> dict[str, Any]:
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
            return {"ok": True, "backend": self.backend_name, "target": "postgresql://***"}
        except Exception as exc:
            return {"ok": False, "backend": self.backend_name, "error": str(exc)}

    def save_server(self, server_meta: dict[str, Any]) -> dict[str, Any]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO secbot_servers (env_id, name, active, host, ssh_port, ssh_user, auth_type, server_profile, os_type)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (env_id) DO UPDATE SET
                      name=EXCLUDED.name, active=EXCLUDED.active, host=EXCLUDED.host,
                      ssh_port=EXCLUDED.ssh_port, ssh_user=EXCLUDED.ssh_user,
                      auth_type=EXCLUDED.auth_type, server_profile=EXCLUDED.server_profile,
                      os_type=EXCLUDED.os_type, updated_at=NOW()
                    """,
                    (
                        str(server_meta.get("env_id") or server_meta.get("id")),
                        str(server_meta.get("name") or ""),
                        bool(server_meta.get("active")),
                        str(server_meta.get("host") or ""),
                        int(server_meta.get("ssh_port") or 22),
                        str(server_meta.get("ssh_user") or "root"),
                        str(server_meta.get("auth_type") or "key"),
                        str(server_meta.get("server_profile") or "linux-server"),
                        str(server_meta.get("os_type") or "linux"),
                    ),
                )
        return {"ok": True, "backend": self.backend_name}

    def save_alert(self, alert: dict[str, Any], host_label: str = "localhost") -> dict[str, Any]:
        raw_key = f"{host_label}|{alert.get('id','')}|{alert.get('title','')}|{alert.get('evidence','')[:80]}"
        aid = "alert_" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO secbot_alerts (alert_id, alert_code, host, severity, tactic, title, technique_ids, evidence, recommendation)
                    VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                    ON CONFLICT (alert_id) DO NOTHING
                    """,
                    (
                        aid,
                        str(alert.get("id") or "SECBOT"),
                        host_label,
                        str(alert.get("severity") or "medium").lower(),
                        str(alert.get("tactic") or "detection"),
                        str(alert.get("title") or ""),
                        json.dumps(alert.get("technique_ids") or []),
                        str(alert.get("evidence") or "")[:300],
                        str(alert.get("recommendation") or "")[:300],
                    ),
                )
        return {"ok": True, "backend": self.backend_name, "alert_id": aid}

    def save_scan(self, scan_summary: dict[str, Any], findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        sid = str(scan_summary.get("scan_id") or f"scan_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}")
        host = str(scan_summary.get("hostname") or "localhost")
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO secbot_scans (scan_id, hostname, server_profile, risk_score, grade, risk_delta, findings_count, severity_counts)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                    ON CONFLICT (scan_id) DO UPDATE SET risk_score=EXCLUDED.risk_score, grade=EXCLUDED.grade
                    """,
                    (
                        sid,
                        host,
                        str(scan_summary.get("server_profile") or "linux-server"),
                        int(scan_summary.get("risk_score", 0)),
                        str(scan_summary.get("grade") or "A"),
                        int(scan_summary.get("risk_delta", 0)),
                        int(scan_summary.get("findings_count", len(findings or []))),
                        json.dumps(scan_summary.get("severity_counts") or {}),
                    ),
                )
        for f in (findings or [])[:30]:
            self.save_alert(f, host_label=host)
        return {"ok": True, "backend": self.backend_name, "scan_id": sid}


def dispatch_webhook_alert(event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Optional JSON webhook dispatcher (`ENIXERA_ALERT_WEBHOOK_URL`) compatible with Slack/Discord/Telegram relays."""
    url = os.environ.get("ENIXERA_ALERT_WEBHOOK_URL", "").strip()
    if not url:
        return {"skipped": True}
    secret = os.environ.get("ENIXERA_ALERT_WEBHOOK_SECRET", "").strip()
    headers = {"X-Enixera-Webhook-Secret": secret} if secret else {}
    status, body = _http_post_json(url, {"event": event_type, "timestamp_utc": _utc_now(), "data": payload}, headers=headers)
    return {"ok": 200 <= status < 300, "status": status, "response": body}


def get_db_adapter(backend: str | None = None) -> BaseDbAdapter:
    """Factory returning the configured BYODB adapter (defaults to standalone SQLite)."""
    chosen = (backend or os.environ.get("ENIXERA_DB_BACKEND") or "sqlite").strip().lower()
    if chosen == "postgres":
        return PostgresDbAdapter()
    if chosen in ("http-nosql", "http", "rest"):
        return HttpNoSqlDbAdapter()
    return SqliteDbAdapter()
