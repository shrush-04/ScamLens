-- ScamLens SQLite Schema
-- Stores detection rules, known brands, educational scam guides,
-- anonymous aggregate report counts, and rate-limiting counters.
-- NOTE: Pasted user messages are NEVER stored anywhere in this database.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    pattern TEXT NOT NULL,
    weight INTEGER NOT NULL DEFAULT 1,
    explanation TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rules_category ON rules (category);

CREATE TABLE IF NOT EXISTS brands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    official_domain TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scam_types (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    how_it_works TEXT NOT NULL,
    common_red_flags TEXT NOT NULL DEFAULT '',
    what_to_do TEXT NOT NULL,
    report_url TEXT NOT NULL
);

-- Stores only the scam category ID and timestamp (never user-submitted text).
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scam_type_id INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (scam_type_id) REFERENCES scam_types(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_reports_scam_type_id ON reports (scam_type_id);

-- Tracks request counts per hashed client IP and fixed time window for rate limiting.
CREATE TABLE IF NOT EXISTS rate_limits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_hash TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 1
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_rate_limits_ip_window
    ON rate_limits (ip_hash, window_start);
