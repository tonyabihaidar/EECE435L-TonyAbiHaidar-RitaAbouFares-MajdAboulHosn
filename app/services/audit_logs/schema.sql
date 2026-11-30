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
        CHECK (related_service IN ('users', 'assets', 'incidents', 'threats', 'reports', 'audit', 'vulnerabilities', 'notifications', 'playbooks')),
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

-- Avoid temporary sorting for common actor and action history queries.
CREATE INDEX IF NOT EXISTS idx_logs_user_time ON logs(user_id, timestamp DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_logs_action_time ON logs(action, timestamp DESC, id DESC);
