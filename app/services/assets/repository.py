"""SQLite queries for assets. No HTTP/business logic belongs here."""
from app.database.connection import get_db


class AssetRepository:
    FIELDS = ("name", "asset_type", "ip_address", "operating_system", "department",
              "owner_id", "location", "criticality", "status")
    UPDATABLE = ("name", "owner_id", "department", "criticality", "status")

    def __init__(self, db=None):
        self.db = db if db is not None else get_db()

    def get(self, asset_id):
        return self.db.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone()

    def list_all(self):
        return self.db.execute("SELECT * FROM assets ORDER BY id").fetchall()

    def create(self, data):
        columns = ",".join(self.FIELDS)
        placeholders = ",".join("?" for _ in self.FIELDS)
        cursor = self.db.execute(
            f"INSERT INTO assets ({columns}) VALUES ({placeholders})",
            tuple(data[field] for field in self.FIELDS),
        )
        self.db.commit()
        return self.get(cursor.lastrowid)

    def update(self, asset_id, changes):
        if not changes or not set(changes).issubset(self.UPDATABLE):
            raise ValueError("Unsupported columns")
        setters = ",".join(f"{key}=?" for key in changes)
        self.db.execute(f"UPDATE assets SET {setters} WHERE id=?",
                        (*changes.values(), asset_id))
        self.db.commit()
        return self.get(asset_id)

    def delete(self, asset_id):
        self.db.execute("DELETE FROM assets WHERE id=?", (asset_id,))
        self.db.commit()

    def search(self, filters):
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
