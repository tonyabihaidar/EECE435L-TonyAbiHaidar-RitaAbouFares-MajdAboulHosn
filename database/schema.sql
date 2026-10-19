-- Security Incident Detection and Response Management System: combined schema (SQLite).
-- Services 1-6 (Tony Abi Haidar, Rita Abou Fares). Tables of services 7-9 (Majd Aboul Hosn) will be appended here.
-- Created automatically by each service's `init-db` command; this file is the same schema in one script.
-- Usage: python scripts/load_database.py --db instance/demo.db [--sample]

PRAGMA foreign_keys = ON;

-- users: Identity service (Service 1). Accounts, roles and status; passwords are stored only as salted hashes.
CREATE TABLE users (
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

-- sessions: Identity service. Opaque bearer tokens are stored only as SHA-256 hashes and expire after 8 hours.
CREATE TABLE sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- assets: Assets service (Service 2). Owner must be an existing user (FK).
CREATE TABLE assets (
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

-- incidents: Incidents service (Service 3). Reporter, affected asset and optional assigned analyst are FKs; RESTRICT keeps history intact.
CREATE TABLE incidents (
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

-- investigation_notes: Incidents service. Notes belong to an incident (deleted with it) and are written by an analyst (FK to users).
CREATE TABLE investigation_notes (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
 analyst_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
 content TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- threats: Threat Intelligence service (Service 4, Rita Abou Fares).
CREATE TABLE threats (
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

-- logs: Audit Logs service (Service 5, Rita Abou Fares). user_id is a FOREIGN KEY to users(id); ON DELETE SET NULL keeps the audit row when an account is removed. Rows are immutable (trigger).
CREATE TABLE logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER CHECK (user_id IS NULL OR user_id > 0)
        REFERENCES users(id) ON DELETE SET NULL,
    action TEXT NOT NULL CHECK (length(trim(action)) BETWEEN 1 AND 100),
    description TEXT NOT NULL CHECK (length(trim(description)) BETWEEN 1 AND 2000),
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (severity IN ('Information', 'Warning', 'Error', 'Critical')),
    related_service TEXT NOT NULL
        CHECK (related_service IN ('users', 'assets', 'incidents', 'threats', 'reports', 'audit')),
    event_id TEXT NOT NULL UNIQUE
);

-- Indexes
CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_incidents_reporter ON incidents(reporter_id);
CREATE INDEX idx_incidents_asset ON incidents(asset_id);
CREATE INDEX idx_incidents_analyst ON incidents(assigned_analyst_id);
CREATE INDEX idx_investigation_notes_incident ON investigation_notes(incident_id);
CREATE INDEX idx_threats_date_added ON threats(date_added, id);
CREATE INDEX idx_threats_severity ON threats(severity);
CREATE INDEX idx_logs_user ON logs(user_id);
CREATE INDEX idx_logs_timestamp ON logs(timestamp);
CREATE INDEX idx_logs_action ON logs(action);

-- Audit immutability: only the FK action (user deleted -> user_id NULL) may modify a log row.
CREATE TRIGGER logs_no_update
BEFORE UPDATE ON logs
WHEN NOT (NEW.user_id IS NULL AND OLD.user_id IS NOT NULL
          AND NEW.id = OLD.id AND NEW.action = OLD.action AND NEW.description = OLD.description
          AND NEW.timestamp = OLD.timestamp AND NEW.severity = OLD.severity
          AND NEW.related_service = OLD.related_service AND NEW.event_id = OLD.event_id)
BEGIN
    SELECT RAISE(ABORT, 'Audit logs are immutable');
END;
