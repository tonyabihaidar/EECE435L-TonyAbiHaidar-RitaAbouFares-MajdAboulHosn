"""All SQL statements for user and session records."""
import hashlib
from datetime import datetime, timezone
from app.database.connection import get_db


class UserRepository:
    """Persist user accounts and authentication sessions in SQLite.

    :ivar db: SQLite connection used for all repository operations.
    :vartype db: sqlite3.Connection
    """

    def __init__(self, db=None):
        """Initialize the repository with a database connection.

        :param db: Optional SQLite connection. When omitted, the Flask
            request-scoped connection is used.
        :type db: sqlite3.Connection or None
        """
        self.db = db or get_db()

    def get_by_id(self, user_id):
        """Return the user identified by its primary key, if present.

        :param user_id: User primary key.
        :type user_id: int
        :returns: Matching database row or ``None``.
        :rtype: sqlite3.Row or None
        """
        return self.db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()

    def get_by_username(self, username):
        """Return the user matching a username, if present.

        :param username: Login name to search for.
        :type username: str
        :returns: Matching database row or ``None``.
        :rtype: sqlite3.Row or None
        """
        return self.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    def get_by_email(self, email):
        """Return the user matching an email address, if present.

        :param email: Email address to search for.
        :type email: str
        :returns: Matching database row or ``None``.
        :rtype: sqlite3.Row or None
        """
        return self.db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

    def list_all(self):
        """Return all users ordered by their primary key.

        :returns: All user database rows.
        :rtype: list[sqlite3.Row]
        """
        return self.db.execute("SELECT * FROM users ORDER BY id").fetchall()

    def create(self, data):
        """Insert a user record and return the newly persisted row.

        :param data: User fields, including the password hash.
        :type data: dict
        :returns: The inserted database row.
        :rtype: sqlite3.Row
        """
        cursor = self.db.execute(
            """INSERT INTO users(full_name,username,email,password_hash,department,role,account_status)
               VALUES(?,?,?,?,?,?,?)""",
            (data["full_name"],data["username"],data["email"],data["password_hash"],
             data["department"],data["role"],data["account_status"]),
        )
        self.db.commit()
        return self.get_by_id(cursor.lastrowid)

    def update(self, user_id, changes):
        """Update permitted profile fields and return the resulting row.

        :param user_id: User primary key.
        :type user_id: int
        :param changes: Profile fields to update.
        :type changes: dict
        :returns: Updated database row or ``None``.
        :rtype: sqlite3.Row or None
        """
        if not changes:
            return self.get_by_id(user_id)
        allowed = {"full_name", "email", "department", "role", "account_status"}
        assert set(changes) <= allowed
        sql = ", ".join(f"{key}=?" for key in changes)
        self.db.execute(f"UPDATE users SET {sql} WHERE id=?", (*changes.values(), user_id))
        self.db.commit()
        return self.get_by_id(user_id)

    def delete(self, user_id):
        """Delete the user with the specified primary key.

        :param user_id: User primary key.
        :type user_id: int
        """
        self.db.execute("DELETE FROM users WHERE id=?", (user_id,))
        self.db.commit()

    def record_login(self, user_id):
        """Store the current UTC timestamp as the user's last login time.

        :param user_id: User primary key.
        :type user_id: int
        """
        self.db.execute("UPDATE users SET last_login_at=? WHERE id=?",
                        (datetime.now(timezone.utc).isoformat(), user_id))
        self.db.commit()

    def create_session(self, user_id, token, expires_at):
        """Store a hashed bearer token and its expiration time.

        :param user_id: User primary key associated with the session.
        :type user_id: int
        :param token: Plain bearer token to hash before storage.
        :type token: str
        :param expires_at: ISO-8601 session expiration timestamp.
        :type expires_at: str
        """
        digest = hashlib.sha256(token.encode()).hexdigest()
        self.db.execute("INSERT INTO sessions(user_id,token_hash,expires_at) VALUES(?,?,?)",
                        (user_id, digest, expires_at))
        self.db.commit()

    def start_session(self, user_id, token, expires_at):
        """Store a new session and the login time in one transaction.

        Sprint 2 optimization: :meth:`create_session` and :meth:`record_login`
        each committed separately, paying two synchronous disk commits per
        login. Here both statements share one commit, and a failure rolls
        both back (a session is never stored without its login time).

        :param user_id: User primary key associated with the session.
        :type user_id: int
        :param token: Plain bearer token to hash before storage.
        :type token: str
        :param expires_at: ISO-8601 session expiration timestamp.
        :type expires_at: str
        """
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self.db:  # commits once on success, rolls back on error
            self.db.execute("INSERT INTO sessions(user_id,token_hash,expires_at) VALUES(?,?,?)",
                            (user_id, digest, expires_at))
            self.db.execute("UPDATE users SET last_login_at=? WHERE id=?",
                            (datetime.now(timezone.utc).isoformat(), user_id))

    def session_user(self, token):
        """Return the active user associated with a valid, unexpired token.

        :param token: Plain bearer token supplied by the client.
        :type token: str
        :returns: Active user database row or ``None``.
        :rtype: sqlite3.Row or None
        """
        digest = hashlib.sha256(token.encode()).hexdigest()
        return self.db.execute(
            """SELECT users.* FROM sessions JOIN users ON users.id=sessions.user_id
               WHERE sessions.token_hash=? AND sessions.expires_at>?
               AND users.account_status='Active'""",
            (digest, datetime.now(timezone.utc).isoformat()),
        ).fetchone()
