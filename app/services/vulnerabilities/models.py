"""Public vulnerability representation (Majd Aboul Hosn)."""
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Vulnerability:
    id: int
    title: str
    description: str
    cve_id: str
    cvss_score: float
    severity: str
    asset_id: int
    discovery_source: str
    status: str
    created_at: str
    resolved_at: str | None

    @classmethod
    def from_row(cls, row):
        return cls(**dict(row))

    def to_dict(self):
        return asdict(self)
