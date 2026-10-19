CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL CHECK(length(trim(title)) BETWEEN 1 AND 255),
    description TEXT NOT NULL CHECK(length(trim(description)) BETWEEN 1 AND 4096),
    cve_id TEXT NOT NULL,
    cvss_score REAL NOT NULL CHECK(typeof(cvss_score) IN ('real','integer') AND cvss_score BETWEEN 0 AND 10),
    severity TEXT NOT NULL CHECK(severity IN ('Low','Medium','High','Critical')),
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE RESTRICT,
    discovery_source TEXT NOT NULL CHECK(length(trim(discovery_source)) BETWEEN 1 AND 255),
    status TEXT NOT NULL DEFAULT 'Open'
        CHECK(status IN ('Open','Under Investigation','In Progress','Resolved','Closed')),
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    CHECK ((status IN ('Resolved','Closed') AND resolved_at IS NOT NULL AND resolved_at >= created_at)
        OR (status IN ('Open','Under Investigation','In Progress') AND resolved_at IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_asset ON vulnerabilities(asset_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cve ON vulnerabilities(cve_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_status ON vulnerabilities(status);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_created ON vulnerabilities(created_at,id);
