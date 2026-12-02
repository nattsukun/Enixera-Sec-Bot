-- Enixera-Sec-Bot — PostgreSQL / Supabase BYODB Schema Migration (v0.3.0)
-- Run this once against your own PostgreSQL or Supabase instance, then set:
--   ENIXERA_DB_BACKEND=postgres
--   DATABASE_URL=postgresql://user:password@host:5432/enixera_sec_bot

CREATE TABLE IF NOT EXISTS secbot_servers (
    env_id          TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    active          BOOLEAN NOT NULL DEFAULT FALSE,
    host            TEXT NOT NULL DEFAULT '',
    ssh_port        INTEGER NOT NULL DEFAULT 22,
    ssh_user        TEXT NOT NULL DEFAULT 'root',
    auth_type       TEXT NOT NULL DEFAULT 'key',
    has_password    BOOLEAN NOT NULL DEFAULT FALSE,
    server_profile  TEXT NOT NULL DEFAULT 'linux-server',
    os_type         TEXT NOT NULL DEFAULT 'linux',
    variable_keys   JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS secbot_scans (
    scan_id         TEXT PRIMARY KEY,
    hostname        TEXT NOT NULL,
    server_profile  TEXT NOT NULL,
    risk_score      INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    grade           TEXT NOT NULL,
    risk_delta      INTEGER NOT NULL DEFAULT 0,
    findings_count  INTEGER NOT NULL DEFAULT 0,
    severity_counts JSONB NOT NULL DEFAULT '{}'::jsonb,
    report_meta     JSONB NOT NULL DEFAULT '{}'::jsonb,
    scanned_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS secbot_alerts (
    alert_id            TEXT PRIMARY KEY,
    alert_code          TEXT NOT NULL,
    host                TEXT NOT NULL,
    severity            TEXT NOT NULL,
    tactic              TEXT NOT NULL DEFAULT 'detection',
    title               TEXT NOT NULL,
    technique_ids       JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence            TEXT NOT NULL DEFAULT '',
    recommendation      TEXT NOT NULL DEFAULT '',
    matched_mitre_count INTEGER NOT NULL DEFAULT 0,
    detected_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS secbot_kv (
    key         TEXT PRIMARY KEY,
    value_json  JSONB NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_secbot_scans_host_time ON secbot_scans (hostname, scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_secbot_scans_grade ON secbot_scans (grade);
CREATE INDEX IF NOT EXISTS idx_secbot_alerts_sev_time ON secbot_alerts (severity, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_secbot_alerts_host ON secbot_alerts (host);
CREATE INDEX IF NOT EXISTS idx_secbot_servers_profile ON secbot_servers (server_profile);
