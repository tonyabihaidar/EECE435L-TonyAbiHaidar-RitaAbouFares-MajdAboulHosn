"""Parameterized SQL for this service's own threat database."""
from app.database.connection import get_db


class ThreatRepository:
    """Store indicators without accessing another service's tables."""

    def __init__(self, db=None):
        self.db = db if db is not None else get_db()

    def get_by_id(self, threat_id):
        return self.db.execute("SELECT * FROM threats WHERE id=?", (threat_id,)).fetchone()

    @staticmethod
    def _where(filters=None):
        """AND filters; type/severity exact and value/source literal substrings.

        SQLite lower() makes substring comparison ASCII case-insensitive.
        Percent and underscore characters have no wildcard meaning here.
        """
        clauses, values = [], []
        for field, value in (filters or {}).items():
            if field in {"threat_type", "severity"}:
                clauses.append(f"{field}=?")
            elif field in {"threat_value", "source"}:
                clauses.append(f"instr(lower({field}), lower(?)) > 0")
            else:
                raise ValueError("Unsupported repository filter")
            values.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        return where, values

    def count(self, filters=None):
        where, values = self._where(filters)
        # SQL identifiers are allowlisted; values use bound parameters.
        return self.db.execute("SELECT count(*) FROM threats" + where, values).fetchone()[0]  # nosec B608

    def list_all(self, filters=None, limit=None, offset=0):
        where, values = self._where(filters)
        # SQL identifiers are allowlisted; values use bound parameters.
        sql = "SELECT * FROM threats" + where + " ORDER BY date_added DESC, id DESC"  # nosec B608
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            values += [limit, offset]
        return self.db.execute(sql, values).fetchall()

    def create(self, data):
        cursor = self.db.execute(
            """INSERT INTO threats
               (threat_type, threat_value, description, severity, source, date_added)
               VALUES (?, ?, ?, ?, ?, ?)""",
            tuple(data[field] for field in (
                "threat_type", "threat_value", "description", "severity", "source", "date_added"
            )),
        )
        self.db.commit()
        return self.get_by_id(cursor.lastrowid)

    def update(self, threat_id, changes):
        if not changes or not set(changes) <= {"description", "severity", "source"}:
            raise ValueError("Unsupported threat update")
        assignments = ", ".join(f"{field}=?" for field in changes)
        self.db.execute(
            # SQL identifiers are allowlisted; values use bound parameters.
            f"UPDATE threats SET {assignments} WHERE id=?", (*changes.values(), threat_id)  # nosec B608
        )
        self.db.commit()
        return self.get_by_id(threat_id)

    def delete(self, threat_id):
        cursor = self.db.execute("DELETE FROM threats WHERE id=?", (threat_id,))
        self.db.commit()
        return cursor.rowcount > 0
