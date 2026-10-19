-- Receipts outlive public notification deletion, preventing retry resurrection.
CREATE TABLE IF NOT EXISTS notification_events (
    event_id TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    recipient_count INTEGER NOT NULL CHECK(recipient_count >= 0),
    received_at TEXT NOT NULL
);
-- Notifications are personal to a user: deleting an account removes them (receipts and audit logs remain).
CREATE TABLE IF NOT EXISTS notifications (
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
CREATE INDEX IF NOT EXISTS idx_notifications_user_created ON notifications(user_id,created_at,id);
CREATE INDEX IF NOT EXISTS idx_notifications_type ON notifications(notification_type);
CREATE INDEX IF NOT EXISTS idx_notifications_severity ON notifications(severity);
CREATE INDEX IF NOT EXISTS idx_notifications_status ON notifications(status);
