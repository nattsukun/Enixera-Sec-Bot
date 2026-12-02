"""Stateful investigation session manager with atomic writes & undo history."""

from __future__ import annotations

import copy
import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from enixera_sec_bot.core.rules_db import default_project_root


def default_sessions_dir() -> Path:
    env_dir = os.environ.get("ENIXERA_SESSIONS_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return default_project_root() / ".enixera_sessions"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    """Atomically write JSON safely across Windows NTFS and POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, str(path))
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


class InvestigationSession:
    """Persistent defensive security investigation session (CLI-Anything state model)."""

    def __init__(self, path: Path, state: dict[str, Any]) -> None:
        self.path = path
        self.state = state
        self._undo_stack: list[dict[str, Any]] = []
        self._redo_stack: list[dict[str, Any]] = []

    @classmethod
    def create(
        cls,
        name: str,
        server_profile: str = "linux-server",
        target_host: str = "localhost",
        output_path: str | Path | None = None,
    ) -> "InvestigationSession":
        sid = f"sg-{uuid.uuid4().hex[:8]}"
        safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in name).strip("_") or sid
        path = (
            Path(output_path)
            if output_path
            else default_sessions_dir() / f"{safe_name}.enixera_sec_bot.json"
        )
        now = _utc_now()
        state: dict[str, Any] = {
            "schema_version": "enixera_sec_bot/v1",
            "session_id": sid,
            "name": name,
            "server_profile": server_profile,
            "target_host": target_host,
            "created_at": now,
            "updated_at": now,
            "risk_score": 0,
            "grade": "A",
            "findings": [],
            "bookmarked_rules": [],
            "rea_triages": [],
            "playbooks": [],
            "notes": [],
            "history": [{"ts": now, "action": "session.create", "detail": f"Created '{name}' ({server_profile})"}],
        }
        sess = cls(path=path, state=state)
        sess.save()
        return sess

    @classmethod
    def load(cls, path: str | Path) -> "InvestigationSession":
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Session file not found: {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        return cls(path=p, state=data)

    def _checkpoint(self) -> None:
        self._undo_stack.append(copy.deepcopy(self.state))
        if len(self._undo_stack) > 50:
            self._undo_stack.pop(0)
        self._redo_stack.clear()

    def save(self) -> Path:
        self.state["updated_at"] = _utc_now()
        atomic_write_json(self.path, self.state)
        return self.path

    def record_findings(self, findings: list[dict[str, Any]], source: str) -> int:
        self._checkpoint()
        existing_keys = {
            (f.get("id"), f.get("title"), f.get("evidence"))
            for f in self.state["findings"]
        }
        added = 0
        for f in findings:
            key = (f.get("id"), f.get("title"), f.get("evidence"))
            if key not in existing_keys:
                self.state["findings"].append(f)
                existing_keys.add(key)
                added += 1
        self.state["history"].append(
            {"ts": _utc_now(), "action": f"findings.add:{source}", "detail": f"Added {added} new finding(s)"}
        )
        self.save()
        return added

    def bookmark_rule(self, rule: dict[str, Any], reason: str = "") -> bool:
        self._checkpoint()
        rid = rule.get("rule_id")
        if any(r.get("rule_id") == rid for r in self.state["bookmarked_rules"]):
            return False
        entry = {
            "rule_id": rid,
            "title": rule.get("title", ""),
            "source": rule.get("source", ""),
            "severity": rule.get("severity", ""),
            "technique_ids": rule.get("technique_ids", []),
            "source_url": rule.get("source_url", ""),
            "reason": reason,
            "added_at": _utc_now(),
        }
        self.state["bookmarked_rules"].append(entry)
        self.state["history"].append(
            {"ts": _utc_now(), "action": "rule.bookmark", "detail": f"{rid}: {entry['title']}"}
        )
        self.save()
        return True

    def record_rea_triage(self, triage: dict[str, Any]) -> None:
        self._checkpoint()
        self.state["rea_triages"].append(triage)
        self.state["history"].append(
            {
                "ts": _utc_now(),
                "action": "rea.triage",
                "detail": f"Triaged {triage.get('target', 'unknown')} ({triage.get('risk_level', 'info')})",
            }
        )
        self.save()

    def add_note(self, text: str) -> None:
        self._checkpoint()
        self.state["notes"].append({"ts": _utc_now(), "text": text})
        self.state["history"].append({"ts": _utc_now(), "action": "note.add", "detail": text[:120]})
        self.save()

    def undo(self) -> bool:
        if not self._undo_stack:
            return False
        self._redo_stack.append(copy.deepcopy(self.state))
        self.state = self._undo_stack.pop()
        self.save()
        return True

    def redo(self) -> bool:
        if not self._redo_stack:
            return False
        self._undo_stack.append(copy.deepcopy(self.state))
        self.state = self._redo_stack.pop()
        self.save()
        return True

    def summary(self) -> dict[str, Any]:
        return {
            "session_id": self.state["session_id"],
            "name": self.state["name"],
            "server_profile": self.state["server_profile"],
            "target_host": self.state["target_host"],
            "path": str(self.path),
            "risk_score": self.state.get("risk_score", 0),
            "grade": self.state.get("grade", "A"),
            "findings_count": len(self.state["findings"]),
            "bookmarked_rules_count": len(self.state["bookmarked_rules"]),
            "rea_triages_count": len(self.state["rea_triages"]),
            "notes_count": len(self.state["notes"]),
            "updated_at": self.state["updated_at"],
        }


def list_sessions(sessions_dir: str | Path | None = None) -> list[dict[str, Any]]:
    root = Path(sessions_dir) if sessions_dir else default_sessions_dir()
    if not root.exists():
        return []
    out: list[dict[str, Any]] = []
    for f in sorted(root.glob("*.enixera_sec_bot.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            sess = InvestigationSession.load(f)
            out.append(sess.summary())
        except Exception:
            continue
    return out
