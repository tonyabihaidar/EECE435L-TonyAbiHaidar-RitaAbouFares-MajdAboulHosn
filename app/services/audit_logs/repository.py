"""Parameterized queries against the audit service's own SQLite database."""
import sqlite3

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
        sql = """INSERT INTO logs(user_id, action, description, timestamp, severity, related_service, event_id)
                 VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(event_id) DO NOTHING"""
        values = tuple(data[key] for key in self.FIELDS)
        try:
            cursor = self.db.execute(sql, values)
        except sqlite3.IntegrityError as error:
            # With the users foreign key, an event for an account deleted before delivery (outbox
            # retry) keeps its record: the actor reference is cleared and noted in the description.
            if data["user_id"] is None or "FOREIGN KEY" not in str(error):
                raise
            note = f" [actor user {data['user_id']} no longer exists]"
            values = (None, data["action"], data["description"][: 2000 - len(note)] + note, *values[3:])
            cursor = self.db.execute(sql, values)
        self.db.commit()
        record = self.db.execute("SELECT * FROM logs WHERE event_id = ?", (data["event_id"],)).fetchone()
        return record, cursor.rowcount == 1

    @classmethod
    def _where(cls, filters=None):
        filters = filters or {}
        if set(filters) - cls.FILTERS:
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
        return where, values

    def count(self, filters=None):
        where, values = self._where(filters)
        # SQL identifiers are allowlisted; values use bound parameters.
        return self.db.execute(f"SELECT count(*) FROM logs WHERE {where}", values).fetchone()[0]  # nosec B608

    def list_all(self, filters=None, limit=None, offset=0):
        where, values = self._where(filters)
        # SQL identifiers are allowlisted; values use bound parameters.
        sql = f"SELECT * FROM logs WHERE {where} ORDER BY timestamp DESC, id DESC"  # nosec B608
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            values += [limit, offset]
        return self.db.execute(sql, values).fetchall()

    def delete(self, log_id):
        self.db.execute("DELETE FROM logs WHERE id = ?", (log_id,))
        self.db.commit()
