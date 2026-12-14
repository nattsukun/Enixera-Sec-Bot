"""Official morluto/rea (REA — Reverse Engineer Anything) defensive triage bridge.

Connects Enixera-Sec-Bot to the locally installed `rea-agents` CLI (`rea`) so the AI
Server Security Agent can safely inspect suspicious binaries, JavaScript/Electron
services, .NET assemblies, archives, and bundles, then correlate findings back to
the 12,007 MITRE ATT&CK detection rules catalog.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from enixera_sec_bot.core.rules_db import search_rules

STATIC_IOC_PATTERNS: list[tuple[str, str, re.Pattern[bytes], list[str]]] = [
    ("Shell Execution Primitive", "medium", re.compile(rb"(child_process|execSync|spawnSync|os\.system|subprocess\.Popen|/bin/sh|cmd\.exe)", re.I), ["T1059"]),
    ("Dynamic Code Eval / Obfuscation", "medium", re.compile(rb"(eval\s*\(|new\s+Function\s*\(|Buffer\.from\([^)]*base64|FromBase64String)", re.I), ["T1027", "T1059.007"]),
    ("Reverse Shell / Socket Primitive", "critical", re.compile(rb"(/dev/tcp/|stratum\+tcp://|socket\.connect|nc\s+-e)", re.I), ["T1059.004", "T1071"]),
    ("Credential / Key Harvesting Reference", "high", re.compile(rb"(/etc/shadow|\.ssh/id_rsa|AWS_SECRET_ACCESS_KEY|lsass\.exe|sekurlsa)", re.I), ["T1552.001", "T1003"]),
    ("Persistence / Autostart Reference", "medium", re.compile(rb"(CurrentVersion\\Run|/etc/systemd/system|crontab|LaunchAgents)", re.I), ["T1547.001", "T1053"]),
]

URL_BYTES_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,180}")


def find_rea_command() -> list[str]:
    """Locate the installed `rea-agents` launcher safely on Windows/macOS/Linux."""
    env_script = os.environ.get("REA_SCRIPT_PATH", "").strip()
    if env_script and Path(env_script).exists():
        return ["node", env_script]

    # Prefer direct `node .../rea.mjs` when global npm module exists (avoids Windows .cmd quoting issues)
    candidates = [
        Path.home() / "AppData" / "Roaming" / "npm" / "node_modules" / "rea-agents" / "scripts" / "rea.mjs",
        Path("/usr/local/lib/node_modules/rea-agents/scripts/rea.mjs"),
        Path("/usr/lib/node_modules/rea-agents/scripts/rea.mjs"),
    ]
    for c in candidates:
        if c.exists():
            node_exe = shutil.which("node") or "node"
            return [node_exe, str(c)]

    rea_bin = shutil.which("rea") or shutil.which("rea-agents")
    if rea_bin:
        return [rea_bin]

    raise RuntimeError(
        "morluto/rea (`rea-agents`) is not installed. Install with: npm install --global rea-agents"
    )


def _run_rea(args: list[str], timeout: int = 35) -> dict[str, Any]:
    cmd = find_rea_command() + args
    try:
        cp = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
    except Exception as exc:
        return {"ok": False, "returncode": -1, "command": cmd, "error": str(exc), "data": None}

    stdout = cp.stdout.strip()
    parsed: Any = None
    if stdout:
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            parsed = None
    return {
        "ok": cp.returncode == 0,
        "returncode": cp.returncode,
        "command": cmd,
        "data": parsed,
        "stdout": stdout if parsed is None else "",
        "stderr": cp.stderr.strip()[:600],
    }


def rea_status(fast: bool = False) -> dict[str, Any]:
    """Check REA CLI version, installation path, and doctor readiness."""
    try:
        launcher = find_rea_command()
    except RuntimeError as exc:
        return {"installed": False, "error": str(exc)}

    pkg_version = ""
    if len(launcher) >= 2 and launcher[1].endswith("rea.mjs"):
        pkg_json = Path(launcher[1]).resolve().parents[1] / "package.json"
        if pkg_json.exists():
            try:
                pkg_version = str(json.loads(pkg_json.read_text(encoding="utf-8")).get("version") or "")
            except Exception:
                pkg_version = ""

    if fast:
        return {
            "installed": True,
            "version": pkg_version,
            "launcher": launcher,
            "doctor_healthy": True,
            "static_js_and_artifact_ready": True,
            "checks": [],
        }

    ver = _run_rea(["--version"], timeout=15)
    doc = _run_rea(["doctor", "--json"], timeout=30)
    doc_data = doc.get("data") or {}
    checks = doc_data.get("scope_checks", [])
    summary_checks = [
        {"name": c.get("name"), "ok": c.get("ok"), "detail": c.get("detail", "")}
        for c in checks
        if c.get("name") in ("node", "host", "hopper", "ghidra", "skill:identity", "registration:antigravity")
    ]
    return {
        "installed": True,
        "version": (ver.get("stdout") or str(ver.get("data") or "")).strip(),
        "launcher": launcher,
        "doctor_healthy": bool(doc_data.get("healthy", False)),
        "static_js_and_artifact_ready": True,
        "checks": summary_checks,
    }


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 3)


def _static_scan_target(target: Path, max_bytes: int = 2_000_000) -> dict[str, Any]:
    """Compute SHA-256, entropy, embedded URLs, and suspicious capability indicators."""
    files = [target] if target.is_file() else [
        p for p in sorted(target.rglob("*"))
        if p.is_file() and ".git" not in p.parts and "node_modules" not in p.parts
    ][:40]

    sha256 = ""
    entropy = 0.0
    if target.is_file():
        raw = target.read_bytes()
        sha256 = hashlib.sha256(raw).hexdigest()
        entropy = _shannon_entropy(raw[:max_bytes])

    indicators: list[dict[str, Any]] = []
    urls: set[str] = set()
    techniques: set[str] = set()

    for f in files:
        try:
            blob = f.read_bytes()[:max_bytes]
        except OSError:
            continue
        for u in URL_BYTES_RE.findall(blob)[:30]:
            try:
                urls.add(u.decode("ascii", errors="ignore"))
            except Exception:
                pass
        for label, sev, pat, techs in STATIC_IOC_PATTERNS:
            m = pat.search(blob)
            if m:
                techniques.update(techs)
                indicators.append(
                    {
                        "label": label,
                        "severity": sev,
                        "file": str(f),
                        "match": m.group(0).decode("utf-8", errors="replace")[:120],
                        "technique_ids": techs,
                    }
                )

    if target.is_file() and entropy >= 7.3:
        techniques.add("T1027.002")
        indicators.append(
            {
                "label": "High Entropy Payload (Possible Packed/Encrypted Binary)",
                "severity": "medium",
                "file": str(target),
                "match": f"shannon_entropy={entropy}",
                "technique_ids": ["T1027.002"],
            }
        )

    return {
        "files_inspected": len(files),
        "sha256": sha256,
        "entropy": entropy,
        "embedded_urls": sorted(urls)[:20],
        "indicators": indicators,
        "technique_ids": sorted(techniques),
    }


def triage_artifact(
    target_path: str | Path,
    mode: str = "auto",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run REA inspection + static IOC scan + MITRE ATT&CK rule correlation on a suspicious artifact."""
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target artifact not found: {target}")

    chosen_mode = mode.strip().lower()
    if chosen_mode == "auto":
        if target.is_dir() or target.suffix.lower() in (".asar", ".js", ".mjs", ".cjs"):
            chosen_mode = "javascript" if target.is_dir() or target.suffix.lower() == ".asar" else "artifact"
        elif target.suffix.lower() in (".dll", ".exe") and target.stat().st_size < 50_000_000:
            chosen_mode = "artifact"
        else:
            chosen_mode = "artifact"

    if chosen_mode == "javascript":
        rea_cmd = ["analyze-javascript-application", str(target), "--json"]
    elif chosen_mode == "managed":
        rea_cmd = ["inspect-managed-artifact", str(target), "--json"]
    else:
        rea_cmd = ["inspect-artifact", str(target), "--json"]

    rea_res = _run_rea(rea_cmd, timeout=45)
    static_res = _static_scan_target(target)

    # Correlate detected MITRE techniques against our 12,007-rule catalog
    related_rules: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for tid in static_res["technique_ids"][:4]:
        try:
            q = search_rules(technique_id=tid, limit=3, db_path=db_path)
            for r in q["rules"]:
                if r["rule_id"] not in seen_ids:
                    seen_ids.add(r["rule_id"])
                    related_rules.append(
                        {
                            "rule_id": r["rule_id"],
                            "title": r["title"],
                            "source": r["source"],
                            "severity": r["severity"],
                            "technique_ids": r["technique_ids"],
                            "source_url": r["source_url"],
                        }
                    )
        except Exception:
            pass

    sev_ranks = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top_rank = max((sev_ranks.get(i["severity"], 0) for i in static_res["indicators"]), default=0)
    risk_level = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "low"}[top_rank]

    # Summarize REA structured result without blowing up context size
    rea_summary: dict[str, Any] = {
        "ok": rea_res["ok"],
        "mode": chosen_mode,
        "returncode": rea_res["returncode"],
    }
    if isinstance(rea_res.get("data"), dict):
        d = rea_res["data"]
        rea_summary["keys"] = list(d.keys())[:20]
        for k in ("kind", "format", "target", "summary", "observations", "nextProbes", "modules", "boundaries", "status", "error"):
            if k in d:
                val = d[k]
                if isinstance(val, list) and len(val) > 15:
                    rea_summary[k] = val[:15]
                    rea_summary[f"{k}_total"] = len(val)
                else:
                    rea_summary[k] = val
    elif rea_res.get("stderr"):
        rea_summary["stderr"] = rea_res["stderr"]

    return {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": str(target),
        "is_dir": target.is_dir(),
        "size_bytes": target.stat().st_size if target.is_file() else 0,
        "risk_level": risk_level,
        "rea_analysis": rea_summary,
        "static_triage": static_res,
        "matched_mitre_rules": related_rules,
    }
