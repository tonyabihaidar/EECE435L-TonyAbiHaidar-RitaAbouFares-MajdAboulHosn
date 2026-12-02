"""Parameterized SQLite persistence for incident records."""
from app.database.connection import get_db


class IncidentRepository:
    """Persist incidents and their investigation notes.

    :ivar db: SQLite connection used for repository operations.
    :vartype db: sqlite3.Connection
    """

    def __init__(self, db=None):
        """Initialize the repository with an optional database connection.

        :param db: SQLite connection, or ``None`` to use the Flask
            request-scoped connection.
        :type db: sqlite3.Connection or None
        """
        self.db = db if db is not None else get_db()

    def create(self, data):
        """Insert an incident and return the persisted row.

        :param data: Validated incident fields.
        :type data: dict
        :returns: The inserted incident row.
        :rtype: sqlite3.Row
        """
        cur = self.db.execute(
            """INSERT INTO incidents(title,description,category,severity,reporter_id,asset_id)
               VALUES(?,?,?,?,?,?)""",
            (data["title"],data["description"],data["category"],data["severity"],
             data["reporter_id"],data["asset_id"]),
        )
        self.db.commit()
        return self.get(cur.lastrowid)

    def get(self, incident_id):
        """Return one incident by primary key, or ``None`` if absent.

        :param incident_id: Incident primary key.
        :type incident_id: int
        :returns: Matching row or ``None``.
        :rtype: sqlite3.Row or None
        """
        return self.db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()

    def list_all(self):
        """Return all incidents ordered by primary key.

        :returns: Incident database rows.
        :rtype: list[sqlite3.Row]
        """
        return self.db.execute("SELECT * FROM incidents ORDER BY id").fetchall()

    def assign(self, incident_id, analyst_id):
        """Assign an incident to an analyst.

        :param incident_id: Incident primary key.
        :type incident_id: int
        :param analyst_id: Analyst user primary key.
        :type analyst_id: int
        :returns: Updated incident row.
        :rtype: sqlite3.Row
        """
        self.db.execute("UPDATE incidents SET assigned_analyst_id=? WHERE id=?",
                        (analyst_id, incident_id))
        self.db.commit()
        return self.get(incident_id)

    def set_status(self, incident_id, status):
        """Set an incident status and timestamp resolutions.

        :param incident_id: Incident primary key.
        :type incident_id: int
        :param status: New validated lifecycle status.
        :type status: str
        :returns: Updated incident row.
        :rtype: sqlite3.Row
        """
        self.db.execute(
            """UPDATE incidents SET status=?,
               resolved_at=CASE WHEN ?='Resolved' THEN strftime('%Y-%m-%dT%H:%M:%fZ','now')
                   ELSE resolved_at END WHERE id=?""",
            (status, status, incident_id),
        )
        self.db.commit()
        return self.get(incident_id)

    def add_note(self, incident_id, analyst_id, content):
        """Insert an investigation note and return the persisted row.

        :param incident_id: Incident primary key.
        :type incident_id: int
        :param analyst_id: Author's user primary key.
        :type analyst_id: int
        :param content: Validated note text.
        :type content: str
        :returns: Inserted note row.
        :rtype: sqlite3.Row
        """
        cur = self.db.execute(
            "INSERT INTO investigation_notes(incident_id,analyst_id,content) VALUES(?,?,?)",
            (incident_id,analyst_id,content),
        )
        self.db.commit()
        return self.db.execute("SELECT * FROM investigation_notes WHERE id=?",
                               (cur.lastrowid,)).fetchone()

    def notes_by_incident(self):
        """Return every investigation note grouped by incident, in one query.

        Sprint 2 optimization: listing N incidents previously issued N
        separate note queries (the N+1 pattern).

        :returns: Mapping of incident id to its note rows ordered by id.
        :rtype: dict[int, list[sqlite3.Row]]
        """
        grouped = {}
        for note in self.db.execute("SELECT * FROM investigation_notes ORDER BY incident_id, id"):
            grouped.setdefault(note["incident_id"], []).append(note)
        return grouped

    def notes(self, incident_id):
        """Return notes for an incident ordered by primary key.

        :param incident_id: Incident primary key.
        :type incident_id: int
        :returns: Investigation note rows.
        :rtype: list[sqlite3.Row]
        """
        return self.db.execute(
            "SELECT * FROM investigation_notes WHERE incident_id=? ORDER BY id",
            (incident_id,),
        ).fetchall()
