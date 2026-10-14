"""OOP representation of an organizational asset."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Asset:
    id: int
    name: str
    asset_type: str
    ip_address: str
    operating_system: str | None
    department: str
    owner_id: int
    location: str | None
    criticality: str
    status: str

    @classmethod
    def from_row(cls, row):
        return cls(**dict(row))

    def to_dict(self):
        return vars(self).copy()
