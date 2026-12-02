"""Real-time tailing LogWatcher for Enixera-Sec-Bot (100% standalone BYODB).

Monitors configured log files for newly appended lines, runs the 18 MITRE ATT&CK
detection signatures in `log_hunter.py`, pushes real-time alerts to SSE
subscribers, persists findings via `get_db_adapter()`, and optionally triggers
JSON webhook notifications (`ENIXERA_ALERT_WEBHOOK_URL`).
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .db_adapter import dispatch_webhook_alert, get_db_adapter
from .log_hunter import SERVER_SIGNATURES


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RealTimeLogWatcher:
    """Thread-safe log tailer with MITRE signature matching & BYODB persistence."""

    def __init__(
        self,
        paths: list[str | Path] | None = None,
        poll_interval: float = 1.0,
        host_label: str = "localhost",
        persist_db: bool = True,
        send_webhook: bool = False,
        max_history: int = 250,
    ) -> None:
        self.paths: list[Path] = [Path(p) for p in (paths or [])]
        self.poll_interval = max(0.25, float(poll_interval))
        self.host_label = host_label
        self.persist_db = persist_db
        self.send_webhook = send_webhook

        self._offsets: dict[str, int] = {}
        self._dedup_seen: set[str] = set()
        self._alerts: deque[dict[str, Any]] = deque(maxlen=max_history)
        self._callbacks: list[Callable[[dict[str, Any]], None]] = []
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def add_callback(self, cb: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            self._callbacks.append(cb)

    def set_paths(self, paths: list[str | Path]) -> None:
        with self._lock:
            self.paths = [Path(p) for p in paths]
            self._offsets.clear()

    def recent_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._alerts)[-limit:]

    def scan_line(self, line: str, source_file: str = "stream") -> list[dict[str, Any]]:
        """Evaluate a single log line against all MITRE detection signatures."""
        hits: list[dict[str, Any]] = []
        text = line.strip()
        if not text:
            return hits

        for sig in SERVER_SIGNATURES:
            if sig.pattern.search(text):
                fingerprint = hashlib.sha256(f"{source_file}|{sig.sig_id}|{text[:140]}".encode("utf-8")).hexdigest()[:16]
                if fingerprint in self._dedup_seen:
                    continue
                self._dedup_seen.add(fingerprint)
                alert = {
                    "id": sig.sig_id,
                    "severity": sig.severity,
                    "tactic": sig.tactic,
                    "technique_ids": list(sig.technique_ids),
                    "title": sig.title,
                    "evidence": f"{Path(source_file).name}: {text[:220]}",
                    "recommendation": sig.recommendation,
                    "source_file": str(source_file),
                    "host": self.host_label,
                    "timestamp_utc": _utc_now(),
                }
                hits.append(alert)
                self._dispatch_alert(alert)
        return hits

    def _dispatch_alert(self, alert: dict[str, Any]) -> None:
        with self._lock:
            self._alerts.append(alert)
            cbs = list(self._callbacks)
        for cb in cbs:
            try:
                cb(alert)
            except Exception:
                pass
        if self.persist_db:
            try:
                get_db_adapter().save_alert(alert, host_label=self.host_label)
            except Exception:
                pass
        if self.send_webhook and str(alert.get("severity", "")).lower() in ("critical", "high"):
            try:
                dispatch_webhook_alert("secbot.alert", alert)
            except Exception:
                pass

    def poll_once(self) -> list[dict[str, Any]]:
        """Read newly appended bytes from all watched files and evaluate lines."""
        found: list[dict[str, Any]] = []
        with self._lock:
            current_paths = list(self.paths)

        for p in current_paths:
            if not p.exists() or not p.is_file():
                continue
            key = str(p.resolve())
            try:
                size = p.stat().st_size
                last_off = self._offsets.get(key)
                if last_off is None:
                    # Start tailing near end (last 8KB max on first attach)
                    last_off = max(0, size - 8192)
                elif size < last_off:
                    # Log rotated/truncated
                    last_off = 0
                if size == last_off:
                    self._offsets[key] = size
                    continue
                with p.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(last_off)
                    chunk = fh.read()
                    self._offsets[key] = fh.tell()
                for line in chunk.splitlines():
                    found.extend(self.scan_line(line, source_file=str(p)))
            except OSError:
                continue
        return found

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(self.poll_interval)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="enixera-log-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def status(self) -> dict[str, Any]:
        return {
            "running": bool(self._thread and self._thread.is_alive()),
            "watched_paths": [str(p) for p in self.paths],
            "poll_interval": self.poll_interval,
            "alerts_buffered": len(self._alerts),
            "host_label": self.host_label,
        }
