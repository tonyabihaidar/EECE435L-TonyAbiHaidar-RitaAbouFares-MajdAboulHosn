"""Public Threat Intelligence record owned by Rita Abou Fares."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Threat:
    """An indicator, its classification, and the date it was recorded."""

    id: int
    threat_type: str
    threat_value: str
    description: str
    severity: str
    source: str
    date_added: str

    @classmethod
    def from_row(cls, row):
        """Build a public model from a SQLite row."""
        return cls(**{field: row[field] for field in cls.__dataclass_fields__})

    def to_dict(self):
        return vars(self).copy()
