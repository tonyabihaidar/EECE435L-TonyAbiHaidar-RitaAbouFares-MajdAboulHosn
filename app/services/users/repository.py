"""All SQL statements for user and session records."""
import hashlib
from datetime import datetime, timezone
from app.database.connection import get_db


class UserRepository:
    """Persist user accounts and authentication sessions in SQLite."""

    def __init__(self, db=None):
        """Initialize the repository with a database connection."""
        self.db = db or get_db()

    def get_by_id(self, user_id):
        """Return the user identified by its primary key, if present."""
        return self.db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()

    def get_by_username(self, username):
        """Return the user matching a username, if present."""
        return self.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    def get_by_email(self, email):
        """Return the user matching an email address, if present."""
        return self.db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

    def list_all(self):
        """Return all users ordered by their primary key."""
        return self.db.execute("SELECT * FROM users ORDER BY id").fetchall()

    def create(self, data):
        """Insert a user record and return the newly persisted row."""
        cursor = self.db.execute(
            """INSERT INTO users(full_name,username,email,password_hash,department,role,account_status)
               VALUES(?,?,?,?,?,?,?)""",
            (data["full_name"],data["username"],data["email"],data["password_hash"],
             data["department"],data["role"],data["account_status"]),
        )
        self.db.commit()
        return self.get_by_id(cursor.lastrowid)

    def update(self, user_id, changes):
        """Update permitted profile fields and return the resulting row."""
        if not changes:
            return self.get_by_id(user_id)
        allowed = {"full_name", "email", "department"}
        assert set(changes) <= allowed
        sql = ", ".join(f"{key}=?" for key in changes)
        self.db.execute(f"UPDATE users SET {sql} WHERE id=?", (*changes.values(), user_id))
        self.db.commit()
        return self.get_by_id(user_id)

    def delete(self, user_id):
        """Delete the user with the specified primary key."""
        self.db.execute("DELETE FROM users WHERE id=?", (user_id,))
        self.db.commit()

    def record_login(self, user_id):
        """Store the current UTC timestamp as the user's last login time."""
        self.db.execute("UPDATE users SET last_login_at=? WHERE id=?",
                        (datetime.now(timezone.utc).isoformat(), user_id))
        self.db.commit()

    def create_session(self, user_id, token, expires_at):
        """Store a hashed bearer token and its expiration time."""
        digest = hashlib.sha256(token.encode()).hexdigest()
        self.db.execute("INSERT INTO sessions(user_id,token_hash,expires_at) VALUES(?,?,?)",
                        (user_id, digest, expires_at))
        self.db.commit()

    def session_user(self, token):
        """Return the active user associated with a valid, unexpired token."""
        digest = hashlib.sha256(token.encode()).hexdigest()
        return self.db.execute(
            """SELECT users.* FROM sessions JOIN users ON users.id=sessions.user_id
               WHERE sessions.token_hash=? AND sessions.expires_at>?
               AND users.account_status='Active'""",
            (digest, datetime.now(timezone.utc).isoformat()),
        ).fetchone()
