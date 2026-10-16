"""OOP representation of an organizational asset."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Asset:
    """Immutable representation of an asset record.

    :ivar id: Unique asset identifier.
    :vartype id: int
    :ivar name: Human-readable asset name.
    :vartype name: str
    :ivar asset_type: Asset classification.
    :vartype asset_type: str
    :ivar ip_address: IPv4 or IPv6 address assigned to the asset.
    :vartype ip_address: str
    :ivar operating_system: Operating system, when applicable.
    :vartype operating_system: str or None
    :ivar department: Department responsible for the asset.
    :vartype department: str
    :ivar owner_id: User who owns the asset.
    :vartype owner_id: int
    :ivar location: Physical or logical asset location.
    :vartype location: str or None
    :ivar criticality: Business criticality level.
    :vartype criticality: str
    :ivar status: Current asset status.
    :vartype status: str
    """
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
        """Build an asset from a SQLite row mapping.

        :param row: Row containing columns matching the dataclass fields.
        :type row: sqlite3.Row
        :returns: A populated :class:`Asset`.
        :rtype: Asset
        """
        return cls(**dict(row))

    def to_dict(self):
        """Return a shallow dictionary copy of the asset fields.

        :returns: Asset fields as a dictionary.
        :rtype: dict
        """
        return vars(self).copy()
