"""Immutable audit event; actor IDs are logical identity-service references."""
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class AuditLog:
    id: int
    user_id: int | None
    action: str
    description: str
    timestamp: str
    severity: str
    related_service: str
    event_id: str

    @classmethod
    def from_row(cls, row):
        return cls(**dict(row))

    def to_dict(self):
        return asdict(self)
