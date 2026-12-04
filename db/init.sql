CREATE TABLE IF NOT EXISTS projects (
    id          SERIAL PRIMARY KEY,
    name        VARCHAR(120) NOT NULL,
    source_type VARCHAR(30)  NOT NULL,
    source_ref  TEXT,
    manifest    TEXT         NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scans (
    id            SERIAL PRIMARY KEY,
    project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    status        VARCHAR(20) NOT NULL,
    health_score  INTEGER,
    critical_cnt  INTEGER NOT NULL DEFAULT 0,
    high_cnt      INTEGER NOT NULL DEFAULT 0,
    eol_cnt       INTEGER NOT NULL DEFAULT 0,
    abandoned_cnt INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS findings (
    id          SERIAL PRIMARY KEY,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    category    VARCHAR(30) NOT NULL,
    severity    VARCHAR(15) NOT NULL,
    package     VARCHAR(160) NOT NULL,
    version     VARCHAR(80),
    title       TEXT NOT NULL,
    reference   TEXT
);

CREATE INDEX IF NOT EXISTS idx_scans_project_created ON scans (project_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings (scan_id);
