"""Public notification fields; transport receipts remain internal."""
from dataclasses import asdict, dataclass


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
        return asdict(self)
