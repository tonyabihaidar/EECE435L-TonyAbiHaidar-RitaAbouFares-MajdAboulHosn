"""Incident and investigation note data transfer models."""
from dataclasses import dataclass, asdict


@dataclass(frozen=True)
class Incident:
    id: int
    title: str
    description: str
    category: str
    severity: str
    reporter_id: int
    asset_id: int
    assigned_analyst_id: int | None
    status: str
    created_at: str
    resolved_at: str | None

    @classmethod
    def from_row(cls, row):
        return cls(**{key: row[key] for key in cls.__dataclass_fields__})

    def to_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class InvestigationNote:
    id: int
    incident_id: int
    analyst_id: int
    content: str
    created_at: str

    @classmethod
    def from_row(cls, row):
        return cls(**{key: row[key] for key in cls.__dataclass_fields__})

    def to_dict(self):
        return asdict(self)
