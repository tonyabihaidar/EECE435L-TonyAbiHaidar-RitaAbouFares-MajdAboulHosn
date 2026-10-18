"""Parameterized queries against the audit service's own SQLite database."""
from app.database.connection import get_db


class AuditLogRepository:
    FIELDS = ("user_id", "action", "description", "timestamp", "severity", "related_service", "event_id")
    FILTERS = {"user_id", "action", "severity", "related_service", "from", "to"}

    def __init__(self, db=None):
        self.db = db if db is not None else get_db()

    def get(self, log_id):
        return self.db.execute("SELECT * FROM logs WHERE id = ?", (log_id,)).fetchone()

    def create(self, data):
        """Return (record, inserted); event-ID retries preserve the first record."""
        cursor = self.db.execute(
            """INSERT INTO logs(user_id, action, description, timestamp, severity, related_service, event_id)
               VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(event_id) DO NOTHING""",
            tuple(data[key] for key in self.FIELDS),
        )
        self.db.commit()
        record = self.db.execute("SELECT * FROM logs WHERE event_id = ?", (data["event_id"],)).fetchone()
        return record, cursor.rowcount == 1

    def list_all(self, filters=None):
        filters = filters or {}
        if set(filters) - self.FILTERS:
            raise ValueError("Unsupported audit filter")
        conditions, values = [], []
        for key, value in filters.items():
            if key == "from":
                conditions.append("timestamp >= ?")
            elif key == "to":
                conditions.append("timestamp < ?")
            else:
                conditions.append(f"{key} = ?")
            values.append(value)
        where = " AND ".join(conditions) if conditions else "1 = 1"
        return self.db.execute(
            f"SELECT * FROM logs WHERE {where} ORDER BY timestamp DESC, id DESC", values
        ).fetchall()

    def delete(self, log_id):
        self.db.execute("DELETE FROM logs WHERE id = ?", (log_id,))
        self.db.commit()
