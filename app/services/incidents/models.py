"""Incident and investigation note data transfer models."""
from dataclasses import dataclass, asdict


@dataclass(frozen=True)
class Incident:
    """Immutable representation of an incident record.

    :ivar id: Unique incident identifier.
    :vartype id: int
    :ivar title: Short incident title.
    :vartype title: str
    :ivar description: Detailed incident description.
    :vartype description: str
    :ivar category: Incident category.
    :vartype category: str
    :ivar severity: Incident severity level.
    :vartype severity: str
    :ivar reporter_id: User who reported the incident.
    :vartype reporter_id: int
    :ivar asset_id: Affected asset identifier.
    :vartype asset_id: int
    :ivar assigned_analyst_id: Analyst assigned to investigate the incident.
    :vartype assigned_analyst_id: int or None
    :ivar status: Current incident lifecycle status.
    :vartype status: str
    :ivar created_at: UTC creation timestamp.
    :vartype created_at: str
    :ivar resolved_at: UTC resolution timestamp, if resolved.
    :vartype resolved_at: str or None
    """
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
        """Build an incident from a SQLite row mapping.

        :param row: SQLite row containing incident columns.
        :type row: sqlite3.Row
        :returns: A populated incident model.
        :rtype: Incident
        """
        return cls(**{key: row[key] for key in cls.__dataclass_fields__})

    def to_dict(self):
        """Return the incident as a dictionary.

        :returns: All incident fields.
        :rtype: dict
        """
        return asdict(self)


@dataclass(frozen=True)
class InvestigationNote:
    """Immutable representation of an incident investigation note.

    :ivar id: Unique note identifier.
    :vartype id: int
    :ivar incident_id: Incident associated with the note.
    :vartype incident_id: int
    :ivar analyst_id: User who wrote the note.
    :vartype analyst_id: int
    :ivar content: Note text.
    :vartype content: str
    :ivar created_at: UTC creation timestamp.
    :vartype created_at: str
    """
    id: int
    incident_id: int
    analyst_id: int
    content: str
    created_at: str

    @classmethod
    def from_row(cls, row):
        """Build a note from a SQLite row mapping.

        :param row: SQLite row containing note columns.
        :type row: sqlite3.Row
        :returns: A populated investigation note.
        :rtype: InvestigationNote
        """
        return cls(**{key: row[key] for key in cls.__dataclass_fields__})

    def to_dict(self):
        """Return the note as a dictionary.

        :returns: All investigation note fields.
        :rtype: dict
        """
        return asdict(self)
