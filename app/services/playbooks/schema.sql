CREATE TABLE IF NOT EXISTS playbooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 255),
    description TEXT NOT NULL CHECK(length(trim(description)) BETWEEN 1 AND 4096),
    incident_category TEXT NOT NULL CHECK(length(trim(incident_category)) BETWEEN 1 AND 100),
    severity TEXT NOT NULL CHECK(severity IN ('Low','Medium','High','Critical')),
    created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE TABLE IF NOT EXISTS response_actions (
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
CREATE TABLE IF NOT EXISTS response_action_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id INTEGER NOT NULL REFERENCES response_actions(id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK(status IN ('Pending','In Progress','Completed')),
    assigned_user_id INTEGER REFERENCES users(id) ON DELETE RESTRICT,
    completed_at TEXT,
    changed_by INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    changed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_playbooks_created ON playbooks(created_at,id);
CREATE INDEX IF NOT EXISTS idx_actions_assignee ON response_actions(assigned_user_id);
CREATE INDEX IF NOT EXISTS idx_action_history_action ON response_action_history(action_id,id);
CREATE TRIGGER IF NOT EXISTS action_history_no_update
BEFORE UPDATE ON response_action_history
BEGIN
    SELECT RAISE(ABORT, 'Action history is immutable');
END;
CREATE TRIGGER IF NOT EXISTS action_history_no_delete
BEFORE DELETE ON response_action_history
BEGIN
    SELECT RAISE(ABORT, 'Action history must be retained');
END;
