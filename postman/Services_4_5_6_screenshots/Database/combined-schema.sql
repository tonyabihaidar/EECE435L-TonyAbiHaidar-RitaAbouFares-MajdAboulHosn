-- Existing team schema followed by Rita-owned additive tables. No data reset.

-- Teammate Users Assets Incidents
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  full_name TEXT NOT NULL,
  username TEXT NOT NULL COLLATE NOCASE UNIQUE,
  email TEXT NOT NULL COLLATE NOCASE UNIQUE,
  password_hash TEXT NOT NULL,
  department TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('Administrator', 'Security Analyst', 'Regular User', 'Auditor')),
  account_status TEXT NOT NULL DEFAULT 'Active'
    CHECK(account_status IN ('Active','Inactive','Suspended')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  last_login_at TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    operating_system TEXT,
    department TEXT NOT NULL,
    owner_id INTEGER NOT NULL,
    location TEXT,
    criticality TEXT NOT NULL
        CHECK (criticality IN ('Low', 'Medium', 'High', 'Critical')),
    status TEXT NOT NULL DEFAULT 'Active'
        CHECK (status IN ('Active', 'Inactive', 'Under Maintenance')),

    FOREIGN KEY (owner_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS incidents (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 title TEXT NOT NULL,
 description TEXT NOT NULL,
 category TEXT NOT NULL,
 severity TEXT NOT NULL CHECK(severity IN ('Low','Medium','High','Critical')),
 reporter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
 asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE RESTRICT,
 assigned_analyst_id INTEGER REFERENCES users(id) ON DELETE RESTRICT,
 status TEXT NOT NULL DEFAULT 'Open'
   CHECK(status IN ('Open','Under Investigation','Mitigated','Resolved','Closed')),
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_reporter ON incidents(reporter_id);
CREATE INDEX IF NOT EXISTS idx_incidents_asset ON incidents(asset_id);
CREATE INDEX IF NOT EXISTS idx_incidents_analyst ON incidents(assigned_analyst_id);

CREATE TABLE IF NOT EXISTS investigation_notes (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
 analyst_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
 content TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_investigation_notes_incident ON investigation_notes(incident_id);


-- Threat Intelligence Rita Abou Fares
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


-- Security Audit Logging Rita Abou Fares
-- Audit-owned table; historical actors are nullable logical user references.
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER CHECK (user_id IS NULL OR user_id > 0),
    action TEXT NOT NULL CHECK (length(trim(action)) BETWEEN 1 AND 100),
    description TEXT NOT NULL CHECK (length(trim(description)) BETWEEN 1 AND 2000),
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (severity IN ('Information', 'Warning', 'Error', 'Critical')),
    related_service TEXT NOT NULL
        CHECK (related_service IN ('users', 'assets', 'incidents', 'threats', 'reports', 'audit')),
    event_id TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_logs_user ON logs(user_id);
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_action ON logs(action);

-- Retention deletion is authorized at the HTTP boundary; recorded fields never change.
CREATE TRIGGER IF NOT EXISTS logs_no_update
BEFORE UPDATE ON logs
BEGIN
    SELECT RAISE(ABORT, 'Audit logs are immutable');
END;

