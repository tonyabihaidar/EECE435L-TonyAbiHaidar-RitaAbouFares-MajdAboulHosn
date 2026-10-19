-- Security Incident Detection and Response Management System: combined schema (SQLite), services 1-9.
-- Tony Abi Haidar (1-3), Rita Abou Fares (4-6, reports have no table), Majd Aboul Hosn (7-9).
-- Each service creates its own tables with its `init-db` command; this file is the same schema in one script.
-- Usage: python scripts/load_database.py --db instance/demo.db [--sample]

PRAGMA foreign_keys = ON;

-- users: Identity service (Service 1, Tony Abi Haidar). Accounts, roles and status; passwords are stored only as salted hashes.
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

-- assets: Assets service (Service 2, Tony Abi Haidar). Owner must be an existing user (FK).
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

-- incidents: Incidents service (Service 3, Tony Abi Haidar). Reporter, affected asset and optional assigned analyst are FKs; RESTRICT keeps history intact.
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
        CHECK (related_service IN ('users', 'assets', 'incidents', 'threats', 'reports', 'audit', 'vulnerabilities', 'notifications', 'playbooks')),
    event_id TEXT NOT NULL UNIQUE
);

-- vulnerabilities: Vulnerability service (Service 7, Majd Aboul Hosn). Each vulnerability has exactly one affected asset (FK); status and resolved_at are tied by a CHECK.
CREATE TABLE vulnerabilities (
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

-- notification_events: Notification service (Service 8, Majd Aboul Hosn). Delivery receipts that make event ingestion idempotent.
CREATE TABLE notification_events (
    event_id TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    recipient_count INTEGER NOT NULL CHECK(recipient_count >= 0),
    received_at TEXT NOT NULL
);

-- notifications: Notification service. Personal notifications; user_id FK -> users ON DELETE CASCADE (an account removal removes its notifications); read_at is set only when status = Read.
CREATE TABLE notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL CHECK(length(trim(title)) BETWEEN 1 AND 255),
    message TEXT NOT NULL CHECK(length(trim(message)) BETWEEN 1 AND 4096),
    notification_type TEXT NOT NULL CHECK(notification_type IN
        ('Incident Assignment','Security Alert','System Notification','Threat Alert','Vulnerability Alert')),
    severity TEXT NOT NULL CHECK(severity IN ('Low','Medium','High','Critical')),
    status TEXT NOT NULL DEFAULT 'Unread' CHECK(status IN ('Unread','Read')),
    created_at TEXT NOT NULL,
    read_at TEXT,
    event_id TEXT REFERENCES notification_events(event_id) ON DELETE RESTRICT,
    UNIQUE(event_id,user_id),
    CHECK ((status='Unread' AND read_at IS NULL) OR
           (status='Read' AND read_at IS NOT NULL AND read_at >= created_at))
);

-- playbooks: Playbook service (Service 9, Majd Aboul Hosn). created_by is a FK to users; deletion is soft (deleted_at) so history is retained.
CREATE TABLE playbooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 255),
    description TEXT NOT NULL CHECK(length(trim(description)) BETWEEN 1 AND 4096),
    incident_category TEXT NOT NULL CHECK(length(trim(incident_category)) BETWEEN 1 AND 100),
    severity TEXT NOT NULL CHECK(severity IN ('Low','Medium','High','Critical')),
    created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    deleted_at TEXT
);

-- response_actions: Playbook service. Ordered steps (UNIQUE(playbook_id, step_number)) with optional assigned user (FK).
CREATE TABLE response_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_id INTEGER NOT NULL REFERENCES playbooks(id) ON DELETE RESTRICT,
    action_description TEXT NOT NULL CHECK(length(trim(action_description)) BETWEEN 1 AND 4096),
    step_number INTEGER NOT NULL CHECK(typeof(step_number)='integer' AND step_number > 0),
    status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','In Progress','Completed')),
    assigned_user_id INTEGER REFERENCES users(id) ON DELETE RESTRICT,
    completed_at TEXT,
    created_at TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    UNIQUE(playbook_id,step_number),
    CHECK ((status='Completed' AND completed_at IS NOT NULL AND completed_at >= created_at)
        OR (status IN ('Pending','In Progress') AND completed_at IS NULL))
);

-- response_action_history: Playbook service. Immutable execution history of every action status change (update/delete triggers abort).
CREATE TABLE response_action_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id INTEGER NOT NULL REFERENCES response_actions(id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK(status IN ('Pending','In Progress','Completed')),
    assigned_user_id INTEGER REFERENCES users(id) ON DELETE RESTRICT,
    completed_at TEXT,
    changed_by INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    changed_at TEXT NOT NULL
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
CREATE INDEX idx_vulnerabilities_asset ON vulnerabilities(asset_id);
CREATE INDEX idx_vulnerabilities_cve ON vulnerabilities(cve_id);
CREATE INDEX idx_vulnerabilities_severity ON vulnerabilities(severity);
CREATE INDEX idx_vulnerabilities_status ON vulnerabilities(status);
CREATE INDEX idx_vulnerabilities_created ON vulnerabilities(created_at,id);
CREATE INDEX idx_notifications_user_created ON notifications(user_id,created_at,id);
CREATE INDEX idx_notifications_type ON notifications(notification_type);
CREATE INDEX idx_notifications_severity ON notifications(severity);
CREATE INDEX idx_notifications_status ON notifications(status);
CREATE INDEX idx_playbooks_created ON playbooks(created_at,id);
CREATE INDEX idx_actions_assignee ON response_actions(assigned_user_id);
CREATE INDEX idx_action_history_action ON response_action_history(action_id,id);

-- Immutability triggers: audit logs may only lose user_id through the FK action; action history is append-only.
CREATE TRIGGER logs_no_update
BEFORE UPDATE ON logs
WHEN NOT (NEW.user_id IS NULL AND OLD.user_id IS NOT NULL
          AND NEW.id = OLD.id AND NEW.action = OLD.action AND NEW.description = OLD.description
          AND NEW.timestamp = OLD.timestamp AND NEW.severity = OLD.severity
          AND NEW.related_service = OLD.related_service AND NEW.event_id = OLD.event_id)
BEGIN
    SELECT RAISE(ABORT, 'Audit logs are immutable');
END;
CREATE TRIGGER action_history_no_update
BEFORE UPDATE ON response_action_history
BEGIN
    SELECT RAISE(ABORT, 'Action history is immutable');
END;
CREATE TRIGGER action_history_no_delete
BEFORE DELETE ON response_action_history
BEGIN
    SELECT RAISE(ABORT, 'Action history must be retained');
END;
