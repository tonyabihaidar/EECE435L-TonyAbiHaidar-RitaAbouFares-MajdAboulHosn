"""SQLite queries for assets. No HTTP/business logic belongs here."""
from app.database.connection import get_db


class AssetRepository:
    """Persist and query asset records.

    :ivar db: SQLite connection used for repository operations.
    :vartype db: sqlite3.Connection
    """
    FIELDS = ("name", "asset_type", "ip_address", "operating_system", "department",
              "owner_id", "location", "criticality", "status")
    UPDATABLE = ("name", "owner_id", "department", "criticality", "status")

    def __init__(self, db=None):
        """Initialize the repository with an optional database connection.

        :param db: SQLite connection, or ``None`` to use the Flask
            request-scoped connection.
        :type db: sqlite3.Connection or None
        """
        self.db = db if db is not None else get_db()

    def get(self, asset_id):
        """Return one asset by primary key, or ``None`` if absent.

        :param asset_id: Asset primary key.
        :type asset_id: int
        :returns: Matching asset row or ``None``.
        :rtype: sqlite3.Row or None
        """
        return self.db.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone()

    def list_all(self):
        """Return all assets ordered by primary key.

        :returns: Asset database rows.
        :rtype: list[sqlite3.Row]
        """
        return self.db.execute("SELECT * FROM assets ORDER BY id").fetchall()

    def create(self, data):
        """Insert an asset and return the newly persisted row.

        :param data: Validated asset fields.
        :type data: dict
        :returns: The inserted asset row.
        :rtype: sqlite3.Row
        """
        columns = ",".join(self.FIELDS)
        placeholders = ",".join("?" for _ in self.FIELDS)
        cursor = self.db.execute(
            f"INSERT INTO assets ({columns}) VALUES ({placeholders})",
            tuple(data[field] for field in self.FIELDS),
        )
        self.db.commit()
        return self.get(cursor.lastrowid)

    def update(self, asset_id, changes):
        """Update permitted fields for an asset and return the resulting row.

        :param asset_id: Asset primary key.
        :type asset_id: int
        :param changes: Validated fields to update.
        :type changes: dict
        :returns: Updated asset row.
        :rtype: sqlite3.Row
        :raises ValueError: If fields outside ``UPDATABLE`` are supplied.
        """
        if not changes or not set(changes).issubset(self.UPDATABLE):
            raise ValueError("Unsupported columns")
        setters = ",".join(f"{key}=?" for key in changes)
        self.db.execute(f"UPDATE assets SET {setters} WHERE id=?",
                        (*changes.values(), asset_id))
        self.db.commit()
        return self.get(asset_id)

    def delete(self, asset_id):
        """Delete an asset by primary key.

        :param asset_id: Asset primary key.
        :type asset_id: int
        """
        self.db.execute("DELETE FROM assets WHERE id=?", (asset_id,))
        self.db.commit()

    def search(self, filters):
        """Return assets matching validated equality and name filters.

        :param filters: Whitelisted search fields and values.
        :type filters: dict
        :returns: Matching asset database rows.
        :rtype: list[sqlite3.Row]
        """
        # Validated against a whitelist in AssetService before reaching this point.
        conditions = []
        values = []
        for key, value in filters.items():
            if key == "name":
                conditions.append("LOWER(name) LIKE ?")
                values.append(f"%{value.lower()}%")
            else:
                conditions.append(f"{key} = ?")
                values.append(value)
        where = " AND ".join(conditions) if conditions else "1=1"
        return self.db.execute(f"SELECT * FROM assets WHERE {where} ORDER BY id", values).fetchall()
