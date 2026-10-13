"""Data model for a user (without their password hash in public output)."""
from dataclasses import dataclass


@dataclass(frozen=True)
class User:
    """Public user data model that intentionally excludes password hashes."""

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
        """Build a user model from a database row."""
        return cls(**{name: row[name] for name in cls.__dataclass_fields__})

    def to_dict(self):
        """Return the model fields as a dictionary."""
        return vars(self).copy()
