CREATE TABLE IF NOT EXISTS threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_type TEXT NOT NULL CHECK (
        threat_type IN ('IP Address', 'Domain', 'File Hash', 'Malware Signature', 'Other Indicators')
    ),
    threat_value TEXT NOT NULL CHECK (length(trim(threat_value)) > 0),
    description TEXT NOT NULL CHECK (length(trim(description)) > 0),
    severity TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    source TEXT NOT NULL CHECK (length(trim(source)) > 0),
    date_added TEXT NOT NULL,
    UNIQUE (threat_type, threat_value)
);
CREATE INDEX IF NOT EXISTS idx_threats_date_added ON threats(date_added, id);
CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats(severity);
-- Filter equality followed by the API's stable newest-first ordering.
CREATE INDEX IF NOT EXISTS idx_threats_severity_date ON threats(severity, date_added DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_threats_type_date ON threats(threat_type, date_added DESC, id DESC);
