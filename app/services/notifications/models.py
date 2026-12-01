"""Public notification fields; transport receipts remain internal."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Notification:
    id: int
    user_id: int
    title: str
    message: str
    notification_type: str
    severity: str
    status: str
    created_at: str
    read_at: str | None

    @classmethod
    def from_row(cls, row):
        return cls(**{key:row[key] for key in cls.__dataclass_fields__})

    def to_dict(self):
        # Sprint 2 optimization: every field is a str, int or None, so a shallow copy gives the
        # same result as dataclasses.asdict() without its recursive deep copy.
        return dict(self.__dict__)
