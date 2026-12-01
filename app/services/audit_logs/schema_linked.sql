-- Used instead of schema.sql when the audit tables share a database with the identity `users` table.
-- logs.user_id is then a real foreign key to users(id): deleting a user keeps the audit rows and
-- sets the actor reference to NULL (the only change the immutability trigger allows).
CREATE TABLE IF NOT EXISTS logs (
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
CREATE INDEX IF NOT EXISTS idx_logs_user ON logs(user_id);
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_action ON logs(action);

-- Recorded fields never change. The single permitted update is the FK action clearing user_id
-- when the referenced account is deleted.
DROP TRIGGER IF EXISTS logs_no_update;
CREATE TRIGGER logs_no_update
BEFORE UPDATE ON logs
WHEN NOT (NEW.user_id IS NULL AND OLD.user_id IS NOT NULL
          AND NEW.id = OLD.id AND NEW.action = OLD.action AND NEW.description = OLD.description
          AND NEW.timestamp = OLD.timestamp AND NEW.severity = OLD.severity
          AND NEW.related_service = OLD.related_service AND NEW.event_id = OLD.event_id)
BEGIN
    SELECT RAISE(ABORT, 'Audit logs are immutable');
END;

-- Avoid temporary sorting for common actor and action history queries.
CREATE INDEX IF NOT EXISTS idx_logs_user_time ON logs(user_id, timestamp DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_logs_action_time ON logs(action, timestamp DESC, id DESC);
