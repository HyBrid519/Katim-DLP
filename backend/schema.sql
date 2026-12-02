-- =============================================================================
-- Katim — Zero-PII SQLite Telemetry Schema (Locked Design Artifact)
-- Matches Section 07 (Page 7) of `Katim_Technical_Brief.pdf`.
--
-- Security Invariant:
-- ZERO raw customer PII or secret values are ever persisted in this database.
-- Placeholder-to-entity mappings (`vault_entries`) exist strictly in the
-- employee browser's isolated `chrome.storage.session` memory.
-- =============================================================================

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS incidents (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ts             TEXT    NOT NULL,
    employee_hash  TEXT    NOT NULL CHECK (length(employee_hash) = 64),
    department     TEXT    NOT NULL,
    platform       TEXT    NOT NULL,
    action         TEXT    NOT NULL CHECK (action IN ('ALLOW', 'PSEUDONYMIZE', 'BLOCK', 'MONITOR')),
    risk_score     INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    entities_json  TEXT    NOT NULL CHECK (json_valid(entities_json)),
    law_refs       TEXT    NOT NULL DEFAULT '',
    latency_ms     INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0)
);

CREATE INDEX IF NOT EXISTS idx_incidents_ts
    ON incidents (ts DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_department_action
    ON incidents (department, action);
