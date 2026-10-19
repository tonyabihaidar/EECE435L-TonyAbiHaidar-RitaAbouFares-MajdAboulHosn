"""Public dataclasses for playbooks and response actions."""
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Playbook:
    id: int
    name: str
    description: str
    incident_category: str
    severity: str
    created_by: int
    created_at: str

    @classmethod
    def from_row(cls, row):
        return cls(**{key:row[key] for key in cls.__dataclass_fields__})

    def to_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class ResponseAction:
    id: int
    playbook_id: int
    action_description: str
    step_number: int
    status: str
    assigned_user_id: int | None
    completed_at: str | None
    created_at: str

    @classmethod
    def from_row(cls, row):
        return cls(**{key:row[key] for key in cls.__dataclass_fields__})

    def to_dict(self):
        return asdict(self)
