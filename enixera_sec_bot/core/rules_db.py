"""MITRE ATT&CK Detection Rules SQLite FTS5 catalog engine.

Ingests the open-source Rulehound MITRE ATT&CK Detection Rules workbook
(Sigma, Elastic, Splunk, Anvilogic Forge, Sublime, Panther — 12,000+ rules)
into a fast local SQLite FTS5 database with server-profile tagging and
coverage gap analytics.
"""

from __future__ import annotations

import collections
import json
import os
import re
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SPREADSHEET_ID = "1P47cptGeHkjCbmeWXQ7wiQavjTa6DgeZxRW9H6hC4sY"
SPREADSHEET_URL = (
    f"https://docs.google.com/spreadsheets/d/{SPREADSHEET_ID}/edit?usp=drivesdk"
)

SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
    "informational": 1,
    "unspecified": 0,
}

TACTIC_ORDER = [
    ("Reconnaissance", "TA0043"),
    ("Resource Development", "TA0042"),
    ("Initial Access", "TA0001"),
    ("Execution", "TA0002"),
    ("Persistence", "TA0003"),
    ("Privilege Escalation", "TA0004"),
    ("Stealth", "TA0005"),
    ("Defense Impairment", "TA0112"),
    ("Credential Access", "TA0006"),
    ("Discovery", "TA0007"),
    ("Lateral Movement", "TA0008"),
    ("Collection", "TA0009"),
    ("Command and Control", "TA0011"),
    ("Exfiltration", "TA0010"),
    ("Impact", "TA0040"),
    ("Unmapped", "UNMAPPED"),
]

TACTIC_ID_MAP = dict(TACTIC_ORDER)

SERVER_TAG_KEYWORDS: dict[str, tuple[str, ...]] = {
    "linux": ("linux", "auditd", "systemd", "bash", "cron", "syslog", "pam", "/etc/", "/dev/tcp", "sshd", "lnx_"),
    "windows": ("windows", "sysmon", "powershell", "win_", "event logs", "registry", "wmi", "kerberos", "ntlm", "rdp", "iis"),
    "ssh": ("ssh", "sshd", "openssh", "authorized_keys"),
    "docker": ("docker", "containerd", "container"),
    "kubernetes": ("kubernetes", "k8s", "kubectl", "kubelet", "helm"),
    "webserver": ("webserver", "nginx", "apache", "iis", "webshell", "web shell", "sql injection", "sqli", "xss", "rce", "httpd", "tomcat", "caddy", "haproxy", "proxy_web"),
    "firewall": ("firewall", "iptables", "ufw", "netfilter", "nftables", "waf", "palo alto", "fortinet", "cisco"),
    "network": ("network", "zeek", "suricata", "pcap", "netflow", "proxy", "dns", "vpn", "tls", "opencanary"),
    "cloud": ("aws", "azure", "gcp", "cloudtrail", "cloud", "iam", "s3", "ec2", "okta", "kubernetes", "entra", "google workspace", "bitbucket"),
    "database": ("postgres", "postgresql", "mysql", "mariadb", "mssql", "mongodb", "redis", "oracle", "sql"),
    "identity": ("identity", "okta", "entra", "active directory", "ldap", "kerberos", "oauth", "mfa", "authentication", "login", "credential"),
    "auditd": ("auditd", "linux / auditd"),
    "sysmon": ("sysmon",),
    "powershell": ("powershell", "ps_script", "ps_module"),
    "email": ("email", "sublime", "phish", "smtp", "o365"),
    "macos": ("macos", "darwin", "launchd"),
}

SERVER_PROFILES: dict[str, dict[str, Any]] = {
    "linux-server": {
        "label": "Linux Production Server (SSH / Auditd / Systemd / Web)",
        "tags": ["linux", "ssh", "auditd", "webserver", "firewall", "network"],
        "recommended_telemetry": [
            "auditd (execve, /etc/passwd, /etc/shadow, sudoers, cron, systemd unit changes)",
            "auth.log / journald (sshd failed/accepted logins, sudo, su, PAM)",
            "nginx / apache access & error logs (webshell, path traversal, RCE, SQLi)",
            "ufw / nftables / iptables firewall drop & outbound C2 logs",
            "file integrity monitoring (AIDE/OSSEC on /usr/bin, /etc/ssh, /etc/systemd)",
        ],
    },
    "windows-server": {
        "label": "Windows Server / Active Directory Host",
        "tags": ["windows", "sysmon", "powershell", "identity", "firewall"],
        "recommended_telemetry": [
            "Sysmon (Event IDs 1, 3, 7, 8, 10, 11, 12/13, 22)",
            "Windows Security Event Log (4624, 4625, 4672, 4688, 4697, 4698, 4720, 4768/4769)",
            "PowerShell Script Block Logging (Event ID 4104) & Module Logging (4103)",
            "Windows Defender / EDR operational logs",
            "Windows Firewall / RDP TerminalServices logs",
        ],
    },
    "container-k8s": {
        "label": "Docker & Kubernetes Cluster",
        "tags": ["docker", "kubernetes", "linux", "cloud", "network"],
        "recommended_telemetry": [
            "Kubernetes API Server Audit Logs (RBAC, exec, secrets, DaemonSet/CronJob creation)",
            "Container runtime / Falco syscall telemetry (container escape, privileged pods)",
            "Linux host auditd & kubelet logs",
            "Ingress / Service Mesh HTTP & DNS logs",
        ],
    },
    "web-api": {
        "label": "Public Web / API / Database Tier",
        "tags": ["webserver", "database", "network", "firewall", "linux", "cloud"],
        "recommended_telemetry": [
            "Reverse proxy / WAF / Nginx / Cloudflare logs (5xx bursts, SQLi/XSS/SSRF, admin scans)",
            "Application auth & API rate-limit logs",
            "Database audit logs (PostgreSQL/MySQL/Redis auth, COPY TO PROGRAM, privilege grants)",
            "Outbound DNS & egress connection logs (C2 / reverse shell / exfiltration)",
        ],
    },
    "cloud-infra": {
        "label": "Cloud Infrastructure (AWS / Azure / GCP / CI-CD)",
        "tags": ["cloud", "identity", "kubernetes", "network"],
        "recommended_telemetry": [
            "AWS CloudTrail / GCP Audit Logs / Azure Activity & Entra ID Sign-in logs",
            "IAM role/policy/key creation & KMS events",
            "GitHub / GitLab / CI-CD runner & repo audit logs",
            "VPC Flow Logs & Cloud DNS query logs",
        ],
    },
    "all-server": {
        "label": "Full Multi-Tier Server & Cloud Estate",
        "tags": ["linux", "windows", "ssh", "docker", "kubernetes", "webserver", "firewall", "network", "cloud", "database", "identity"],
        "recommended_telemetry": [
            "Unified Host Telemetry (Linux auditd + Windows Sysmon + PowerShell 4104)",
            "Network Edge (WAF/Nginx + Firewall + DNS/Zeek/Suricata)",
            "Cloud & Identity Control Plane (CloudTrail/GCP/Azure + IAM/SSO/GitHub)",
            "Container & DB Audit Trails (K8s Audit + PostgreSQL/MySQL/Redis)",
        ],
    },
}


def default_project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def default_db_path() -> Path:
    env_path = os.environ.get("ENIXERA_RULES_DB", "").strip()
    if env_path:
        return Path(env_path)
    return default_project_root() / "data" / "mitre_rules.db"


def default_xlsx_path() -> Path:
    return default_project_root() / "data" / "raw" / "mitre_attack_detection_rules.xlsx"


def normalize_severity(raw: Any) -> str:
    val = str(raw or "").strip().lower()
    if val in ("critical", "high", "medium", "low", "info"):
        return val
    if val == "informational":
        return "info"
    return "unspecified"


def classify_server_tags(title: str, platform: str, source: str, source_url: str) -> list[str]:
    url_path = ""
    if source_url:
        m = re.match(r"^https?://[^/]+/[^/]+/[^/]+/(?:blob|tree)/[^/]+/(.*)$", source_url.strip())
        url_path = m.group(1) if m else urllib.parse.urlparse(source_url).path
    haystack = " ".join([title or "", platform or "", url_path]).lower()
    tags: list[str] = []
    for tag, keywords in SERVER_TAG_KEYWORDS.items():
        if any(kw in haystack for kw in keywords):
            tags.append(tag)
    return sorted(tags)


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;

        DROP TABLE IF EXISTS rule_tactics;
        DROP TABLE IF EXISTS rules_fts;
        DROP TABLE IF EXISTS rules;
        DROP TABLE IF EXISTS catalog_meta;

        CREATE TABLE catalog_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE rules (
            rule_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            source TEXT NOT NULL,
            tactics_json TEXT NOT NULL,
            tactic_ids_json TEXT NOT NULL,
            technique_ids TEXT NOT NULL,
            technique_names TEXT NOT NULL,
            severity TEXT NOT NULL,
            severity_rank INTEGER NOT NULL,
            platform TEXT NOT NULL,
            server_tags TEXT NOT NULL,
            created_at TEXT NOT NULL,
            source_url TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE rule_tactics (
            rule_id TEXT NOT NULL,
            tactic_name TEXT NOT NULL,
            tactic_id TEXT NOT NULL,
            PRIMARY KEY (rule_id, tactic_name)
        );

        CREATE INDEX idx_rules_severity ON rules(severity, severity_rank);
        CREATE INDEX idx_rules_source ON rules(source);
        CREATE INDEX idx_rules_platform ON rules(platform);
        CREATE INDEX idx_rule_tactics_tactic ON rule_tactics(tactic_name, tactic_id);

        CREATE VIRTUAL TABLE rules_fts USING fts5(
            rule_id UNINDEXED,
            title,
            technique_ids,
            technique_names,
            platform,
            source,
            server_tags,
            tactics_text,
            tokenize='unicode61'
        );
        """
    )


def ingest_xlsx(
    xlsx_path: str | Path | None = None,
    db_path: str | Path | None = None,
    summary_json_path: str | Path | None = None,
) -> dict[str, Any]:
    """Parse the MITRE ATT&CK Detection Rules workbook and build SQLite FTS5 DB."""
    import openpyxl

    src_xlsx = Path(xlsx_path) if xlsx_path else default_xlsx_path()
    dst_db = Path(db_path) if db_path else default_db_path()
    if not src_xlsx.exists():
        raise FileNotFoundError(f"Workbook not found: {src_xlsx}")

    dst_db.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.load_workbook(str(src_xlsx), read_only=True, data_only=True)

    summary_meta: dict[str, Any] = {
        "spreadsheet_id": SPREADSHEET_ID,
        "spreadsheet_url": SPREADSHEET_URL,
        "last_synced_utc": "",
        "reported_total_unique_rules": 0,
        "tactic_ids": dict(TACTIC_ID_MAP),
        "source_commits": {},
    }

    if "Summary" in wb.sheetnames:
        ws = wb["Summary"]
        for row in ws.iter_rows(values_only=True):
            vals = [v for v in row if v is not None]
            if not vals:
                continue
            first = str(vals[0]).strip()
            if first == "Last Checked / Synced (UTC)" and len(vals) >= 4:
                summary_meta["last_synced_utc"] = str(vals[1]).strip()
                try:
                    summary_meta["reported_total_unique_rules"] = int(float(vals[3]))
                except (ValueError, TypeError):
                    pass
            elif len(vals) == 4 and str(vals[1]).startswith("TA"):
                summary_meta["tactic_ids"][first] = str(vals[1]).strip()
            elif len(vals) == 3 and first not in ("Rule Source", "MITRE ATT&CK Tactic"):
                try:
                    cnt = int(float(vals[1]))
                    sha = str(vals[2]).strip()
                    summary_meta["source_commits"][first] = {
                        "count": cnt,
                        "commit_sha": sha,
                    }
                except (ValueError, TypeError):
                    pass

    rules_map: dict[str, dict[str, Any]] = {}
    tactic_links: list[tuple[str, str, str]] = []
    tab_counts: dict[str, int] = {}

    for sheet_name in wb.sheetnames:
        if sheet_name == "Summary":
            continue
        ws = wb[sheet_name]
        tactic_id = summary_meta["tactic_ids"].get(sheet_name, "UNMAPPED")
        count = 0
        for row_idx, row in enumerate(ws.iter_rows(values_only=True)):
            if row_idx == 0:
                continue
            if not row or not row[0]:
                continue
            padded = list(row) + [""] * max(0, 10 - len(row))
            rule_id = str(padded[0]).strip()
            if not rule_id:
                continue
            count += 1
            title = str(padded[1] or "").strip()
            source = str(padded[2] or "Unknown").strip()
            tech_ids = str(padded[3] or "").strip()
            tech_names = str(padded[4] or "").strip()
            sev = normalize_severity(padded[5])
            platform = str(padded[6] or "unspecified").strip()
            created = str(padded[7] or "").strip()
            source_url = str(padded[8] or "").strip()
            ingested = str(padded[9] or "").strip()

            tactic_links.append((rule_id, sheet_name, tactic_id))

            existing = rules_map.get(rule_id)
            if existing is None:
                tags = classify_server_tags(title, platform, source, source_url)
                rules_map[rule_id] = {
                    "rule_id": rule_id,
                    "title": title,
                    "source": source,
                    "tactics": [sheet_name],
                    "tactic_ids": [tactic_id],
                    "technique_ids": tech_ids,
                    "technique_names": tech_names,
                    "severity": sev,
                    "severity_rank": SEVERITY_RANK.get(sev, 0),
                    "platform": platform,
                    "server_tags": tags,
                    "created_at": created,
                    "source_url": source_url,
                    "ingested_at": ingested,
                }
            else:
                if sheet_name not in existing["tactics"]:
                    existing["tactics"].append(sheet_name)
                if tactic_id not in existing["tactic_ids"]:
                    existing["tactic_ids"].append(tactic_id)
                if not existing["technique_ids"] and tech_ids:
                    existing["technique_ids"] = tech_ids
                if not existing["technique_names"] and tech_names:
                    existing["technique_names"] = tech_names
                if SEVERITY_RANK.get(sev, 0) > existing["severity_rank"]:
                    existing["severity"] = sev
                    existing["severity_rank"] = SEVERITY_RANK.get(sev, 0)

        tab_counts[sheet_name] = count

    wb.close()

    conn = sqlite3.connect(str(dst_db))
    try:
        _init_schema(conn)
        with conn:
            conn.executemany(
                """
                INSERT INTO rules (
                    rule_id, title, source, tactics_json, tactic_ids_json,
                    technique_ids, technique_names, severity, severity_rank,
                    platform, server_tags, created_at, source_url, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        r["rule_id"],
                        r["title"],
                        r["source"],
                        json.dumps(r["tactics"], ensure_ascii=False),
                        json.dumps(r["tactic_ids"], ensure_ascii=False),
                        r["technique_ids"],
                        r["technique_names"],
                        r["severity"],
                        r["severity_rank"],
                        r["platform"],
                        ",".join(r["server_tags"]),
                        r["created_at"],
                        r["source_url"],
                        r["ingested_at"],
                    )
                    for r in rules_map.values()
                ],
            )
            conn.executemany(
                "INSERT OR IGNORE INTO rule_tactics (rule_id, tactic_name, tactic_id) VALUES (?, ?, ?)",
                tactic_links,
            )
            conn.executemany(
                """
                INSERT INTO rules_fts (
                    rule_id, title, technique_ids, technique_names,
                    platform, source, server_tags, tactics_text
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        r["rule_id"],
                        r["title"],
                        r["technique_ids"],
                        r["technique_names"],
                        r["platform"],
                        r["source"],
                        " ".join(r["server_tags"]),
                        " ".join(r["tactics"]) + " " + " ".join(r["tactic_ids"]),
                    )
                    for r in rules_map.values()
                ],
            )

            built_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            meta_rows = [
                ("spreadsheet_id", SPREADSHEET_ID),
                ("spreadsheet_url", SPREADSHEET_URL),
                ("last_synced_utc", summary_meta["last_synced_utc"]),
                ("built_at_utc", built_at),
                ("total_unique_rules", str(len(rules_map))),
                ("total_tactic_entries", str(len(tactic_links))),
                ("tab_counts_json", json.dumps(tab_counts, ensure_ascii=False)),
                (
                    "source_commits_json",
                    json.dumps(summary_meta["source_commits"], ensure_ascii=False),
                ),
            ]
            conn.executemany(
                "INSERT INTO catalog_meta (key, value) VALUES (?, ?)", meta_rows
            )
    finally:
        conn.close()

    stats = catalog_stats(dst_db)
    summary_out = (
        Path(summary_json_path)
        if summary_json_path
        else dst_db.parent / "catalog_summary.json"
    )
    summary_out.write_text(
        json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return stats


def _connect(db_path: str | Path | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else default_db_path()
    if not path.exists():
        raise FileNotFoundError(
            f"MITRE rules database not found at {path}. Run `enixera_sec_bot rules ingest` first."
        )
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    return conn


def _sanitize_fts_query(raw: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9_.\-]+", raw.strip())
    if not tokens:
        return ""
    return " AND ".join(f'"{t}"' for t in tokens)


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    tags_raw = row["server_tags"] or ""
    return {
        "rule_id": row["rule_id"],
        "title": row["title"],
        "source": row["source"],
        "tactics": json.loads(row["tactics_json"]),
        "tactic_ids": json.loads(row["tactic_ids_json"]),
        "technique_ids": [
            t.strip() for t in (row["technique_ids"] or "").split(",") if t.strip()
        ],
        "technique_names": [
            t.strip() for t in (row["technique_names"] or "").split(",") if t.strip()
        ],
        "severity": row["severity"],
        "platform": row["platform"],
        "server_tags": [t for t in tags_raw.split(",") if t],
        "created_at": row["created_at"],
        "source_url": row["source_url"],
        "ingested_at": row["ingested_at"],
    }


def catalog_stats(db_path: str | Path | None = None) -> dict[str, Any]:
    conn = _connect(db_path)
    try:
        meta = dict(conn.execute("SELECT key, value FROM catalog_meta").fetchall())
        total_rules = conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0]
        sources = {
            r[0]: r[1]
            for r in conn.execute(
                "SELECT source, COUNT(*) FROM rules GROUP BY source ORDER BY COUNT(*) DESC"
            ).fetchall()
        }
        severities = {
            r[0]: r[1]
            for r in conn.execute(
                "SELECT severity, COUNT(*) FROM rules GROUP BY severity ORDER BY MAX(severity_rank) DESC"
            ).fetchall()
        }
        tactics = [
            {"tactic": r[0], "tactic_id": r[1], "count": r[2]}
            for r in conn.execute(
                "SELECT tactic_name, tactic_id, COUNT(*) FROM rule_tactics GROUP BY tactic_name, tactic_id ORDER BY COUNT(*) DESC"
            ).fetchall()
        ]
        tag_counts: collections.Counter[str] = collections.Counter()
        for (tag_str,) in conn.execute("SELECT server_tags FROM rules"):
            if tag_str:
                for t in tag_str.split(","):
                    if t:
                        tag_counts[t] += 1

        return {
            "spreadsheet_id": meta.get("spreadsheet_id", SPREADSHEET_ID),
            "spreadsheet_url": meta.get("spreadsheet_url", SPREADSHEET_URL),
            "last_synced_utc": meta.get("last_synced_utc", ""),
            "built_at_utc": meta.get("built_at_utc", ""),
            "total_unique_rules": total_rules,
            "total_tactic_entries": int(meta.get("total_tactic_entries", "0")),
            "sources": sources,
            "source_commits": json.loads(meta.get("source_commits_json", "{}")),
            "severities": severities,
            "tactics": tactics,
            "server_tag_coverage": dict(tag_counts.most_common()),
            "db_path": str(Path(db_path) if db_path else default_db_path()),
        }
    finally:
        conn.close()


def search_rules(
    query: str = "",
    tactic: str = "",
    technique_id: str = "",
    severity: str = "",
    min_severity: str = "",
    source: str = "",
    platform: str = "",
    server_profile: str = "",
    limit: int = 25,
    offset: int = 0,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Search the 12,000+ MITRE ATT&CK rules catalog with FTS5 + structured filters."""
    conn = _connect(db_path)
    try:
        where: list[str] = []
        params: list[Any] = []
        joins: list[str] = []

        fts_expr = _sanitize_fts_query(query)
        if fts_expr:
            joins.append("JOIN rules_fts f ON f.rule_id = r.rule_id")
            where.append("rules_fts MATCH ?")
            params.append(fts_expr)

        if tactic:
            joins.append("JOIN rule_tactics rt ON rt.rule_id = r.rule_id")
            where.append("(LOWER(rt.tactic_name) LIKE ? OR LOWER(rt.tactic_id) = ?)")
            params.extend([f"%{tactic.strip().lower()}%", tactic.strip().lower()])

        if technique_id:
            where.append("UPPER(r.technique_ids) LIKE ?")
            params.append(f"%{technique_id.strip().upper()}%")

        if severity:
            where.append("r.severity = ?")
            params.append(normalize_severity(severity))

        if min_severity:
            min_rank = SEVERITY_RANK.get(normalize_severity(min_severity), 0)
            where.append("r.severity_rank >= ?")
            params.append(min_rank)

        if source:
            where.append("LOWER(r.source) LIKE ?")
            params.append(f"%{source.strip().lower()}%")

        if platform:
            where.append("(LOWER(r.platform) LIKE ? OR LOWER(r.server_tags) LIKE ?)")
            p = f"%{platform.strip().lower()}%"
            params.extend([p, p])

        if server_profile:
            prof = SERVER_PROFILES.get(server_profile.strip().lower())
            if not prof:
                raise ValueError(
                    f"Unknown server_profile '{server_profile}'. Valid: {', '.join(SERVER_PROFILES)}"
                )
            tag_clauses = [f"(',' || r.server_tags || ',') LIKE ?" for _ in prof["tags"]]
            where.append("(" + " OR ".join(tag_clauses) + ")")
            params.extend([f"%,{t},%" for t in prof["tags"]])

        join_sql = " ".join(joins)
        where_sql = f"WHERE {' AND '.join(where)}" if where else ""

        count_sql = f"SELECT COUNT(DISTINCT r.rule_id) FROM rules r {join_sql} {where_sql}"
        total = conn.execute(count_sql, params).fetchone()[0]

        order_sql = "ORDER BY r.severity_rank DESC, r.created_at DESC, r.title ASC"
        select_sql = (
            f"SELECT DISTINCT r.* FROM rules r {join_sql} {where_sql} "
            f"{order_sql} LIMIT ? OFFSET ?"
        )
        rows = conn.execute(select_sql, [*params, max(1, min(limit, 500)), max(0, offset)]).fetchall()

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "filters": {
                "query": query,
                "tactic": tactic,
                "technique_id": technique_id,
                "severity": severity,
                "min_severity": min_severity,
                "source": source,
                "platform": platform,
                "server_profile": server_profile,
            },
            "rules": [_row_to_dict(r) for r in rows],
        }
    finally:
        conn.close()


def get_rule(rule_id: str, db_path: str | Path | None = None) -> dict[str, Any] | None:
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM rules WHERE rule_id = ?", (rule_id.strip(),)
        ).fetchone()
        if not row:
            return None
        d = _row_to_dict(row)
        d["raw_source_url"] = to_raw_github_url(d["source_url"])
        return d
    finally:
        conn.close()


def to_raw_github_url(url: str) -> str:
    """Convert a github.com blob URL to raw.githubusercontent.com."""
    m = re.match(
        r"^https://github\.com/([^/]+)/([^/]+)/blob/([^/]+)/(.*)$", (url or "").strip()
    )
    if m:
        owner, repo, branch, path = m.groups()
        return f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
    return (url or "").strip()


def fetch_upstream_rule_source(
    rule_id: str,
    timeout: int = 12,
    max_bytes: int = 65536,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Read-only fetch of the actual upstream Sigma/Elastic/Splunk rule definition."""
    rule = get_rule(rule_id, db_path=db_path)
    if not rule:
        raise KeyError(f"Rule ID not found: {rule_id}")
    raw_url = rule["raw_source_url"]
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme != "https" or parsed.netloc not in (
        "raw.githubusercontent.com",
        "github.com",
    ):
        raise ValueError(f"Upstream fetch blocked for non-GitHub host: {raw_url}")

    req = urllib.request.Request(
        raw_url,
        headers={"User-Agent": "enixera-sec-bot/0.1.0 (defensive-security-audit)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            content = resp.read(max_bytes).decode("utf-8", errors="replace")
            return {
                "rule": rule,
                "raw_url": raw_url,
                "status": resp.status,
                "truncated": len(content.encode("utf-8")) >= max_bytes,
                "definition": content,
            }
    except urllib.error.URLError as exc:
        return {
            "rule": rule,
            "raw_url": raw_url,
            "status": 0,
            "error": str(exc),
            "definition": "",
        }


def coverage_matrix(
    server_profile: str = "all-server",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Generate MITRE ATT&CK tactic coverage matrix & telemetry gaps for a server profile."""
    prof_key = (server_profile or "all-server").strip().lower()
    if prof_key not in SERVER_PROFILES:
        raise ValueError(
            f"Unknown server_profile '{server_profile}'. Valid: {', '.join(SERVER_PROFILES)}"
        )
    prof = SERVER_PROFILES[prof_key]
    conn = _connect(db_path)
    try:
        tag_clauses = [f"(',' || r.server_tags || ',') LIKE ?" for _ in prof["tags"]]
        where_sql = "(" + " OR ".join(tag_clauses) + ")"
        params = [f"%,{t},%" for t in prof["tags"]]

        total_matched = conn.execute(
            f"SELECT COUNT(*) FROM rules r WHERE {where_sql}", params
        ).fetchone()[0]

        tactic_rows = conn.execute(
            f"""
            SELECT rt.tactic_name, rt.tactic_id,
                   COUNT(DISTINCT r.rule_id) AS total,
                   SUM(CASE WHEN r.severity = 'critical' THEN 1 ELSE 0 END) AS critical,
                   SUM(CASE WHEN r.severity = 'high' THEN 1 ELSE 0 END) AS high,
                   SUM(CASE WHEN r.severity = 'medium' THEN 1 ELSE 0 END) AS medium,
                   SUM(CASE WHEN r.severity = 'low' THEN 1 ELSE 0 END) AS low
            FROM rule_tactics rt
            JOIN rules r ON r.rule_id = rt.rule_id
            WHERE {where_sql}
            GROUP BY rt.tactic_name, rt.tactic_id
            """,
            params,
        ).fetchall()
        by_tactic = {r["tactic_name"]: dict(r) for r in tactic_rows}

        matrix = []
        low_coverage_tactics = []
        for tname, tid in TACTIC_ORDER:
            entry = by_tactic.get(
                tname,
                {
                    "tactic_name": tname,
                    "tactic_id": tid,
                    "total": 0,
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                },
            )
            matrix.append(entry)
            if tname != "Unmapped" and entry["total"] < 25:
                low_coverage_tactics.append(
                    {"tactic": tname, "tactic_id": tid, "rule_count": entry["total"]}
                )

        tech_counter: collections.Counter[str] = collections.Counter()
        for (tids,) in conn.execute(
            f"SELECT r.technique_ids FROM rules r WHERE {where_sql} AND r.technique_ids != ''",
            params,
        ):
            for tid in tids.split(","):
                t = tid.strip().upper()
                if t:
                    tech_counter[t] += 1

        source_rows = conn.execute(
            f"SELECT r.source, COUNT(*) FROM rules r WHERE {where_sql} GROUP BY r.source ORDER BY COUNT(*) DESC",
            params,
        ).fetchall()

        return {
            "server_profile": prof_key,
            "profile_label": prof["label"],
            "matched_tags": prof["tags"],
            "total_matching_rules": total_matched,
            "sources": {r[0]: r[1] for r in source_rows},
            "tactic_matrix": matrix,
            "top_techniques": [
                {"technique_id": k, "rule_count": v}
                for k, v in tech_counter.most_common(15)
            ],
            "low_coverage_tactics": low_coverage_tactics,
            "recommended_telemetry": prof["recommended_telemetry"],
        }
    finally:
        conn.close()
