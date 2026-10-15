"""Parameterized SQLite persistence for incident records."""
from app.database.connection import get_db


class IncidentRepository:
    def __init__(self, db=None):
        self.db = db if db is not None else get_db()

    def create(self, data):
        cur = self.db.execute(
            """INSERT INTO incidents(title,description,category,severity,reporter_id,asset_id)
               VALUES(?,?,?,?,?,?)""",
            (data["title"],data["description"],data["category"],data["severity"],
             data["reporter_id"],data["asset_id"]),
        )
        self.db.commit()
        return self.get(cur.lastrowid)

    def get(self, incident_id):
        return self.db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()

    def list_all(self):
        return self.db.execute("SELECT * FROM incidents ORDER BY id").fetchall()

    def assign(self, incident_id, analyst_id):
        self.db.execute("UPDATE incidents SET assigned_analyst_id=? WHERE id=?",
                        (analyst_id, incident_id))
        self.db.commit()
        return self.get(incident_id)

    def set_status(self, incident_id, status):
        self.db.execute(
            """UPDATE incidents SET status=?,
               resolved_at=CASE WHEN ?='Resolved' THEN strftime('%Y-%m-%dT%H:%M:%fZ','now')
                   ELSE resolved_at END WHERE id=?""",
            (status, status, incident_id),
        )
        self.db.commit()
        return self.get(incident_id)

    def add_note(self, incident_id, analyst_id, content):
        cur = self.db.execute(
            "INSERT INTO investigation_notes(incident_id,analyst_id,content) VALUES(?,?,?)",
            (incident_id,analyst_id,content),
        )
        self.db.commit()
        return self.db.execute("SELECT * FROM investigation_notes WHERE id=?",
                               (cur.lastrowid,)).fetchone()

    def notes(self, incident_id):
        return self.db.execute(
            "SELECT * FROM investigation_notes WHERE incident_id=? ORDER BY id",
            (incident_id,),
        ).fetchall()
