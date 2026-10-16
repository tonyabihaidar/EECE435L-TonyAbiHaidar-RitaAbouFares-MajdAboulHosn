"""Data model for a user (without their password hash in public output)."""
from dataclasses import dataclass


@dataclass(frozen=True)
class User:
    """Public user data model that excludes password hashes.

    :ivar id: Unique database identifier.
    :vartype id: int
    :ivar full_name: User's display name.
    :vartype full_name: str
    :ivar username: Unique login name.
    :vartype username: str
    :ivar email: User's email address.
    :vartype email: str
    :ivar department: Organizational department.
    :vartype department: str
    :ivar role: Authorization role assigned to the user.
    :vartype role: str
    :ivar account_status: Current account state.
    :vartype account_status: str
    :ivar created_at: UTC creation timestamp.
    :vartype created_at: str
    :ivar last_login_at: UTC timestamp of the last successful login.
    :vartype last_login_at: str or None
    """

    id: int
    full_name: str
    username: str
    email: str
    department: str
    role: str
    account_status: str
    created_at: str
    last_login_at: str | None = None

    @classmethod
    def from_row(cls, row):
        """Build a user model from a database row.

        Password hashes are intentionally not included in the public model.

        :param row: SQLite row containing the user columns.
        :type row: sqlite3.Row
        :returns: A public user model.
        :rtype: User
        """
        return cls(**{name: row[name] for name in cls.__dataclass_fields__})

    def to_dict(self):
        """Return the model fields as a dictionary.

        :returns: A copy of the public user fields.
        :rtype: dict
        """
        return vars(self).copy()
