"""Asset validation, authorization policy and CRUD operations."""
import ipaddress
import sqlite3

from flask import current_app, g, has_app_context, has_request_context
from app.common.errors import ApiError
from app.services.assets.models import Asset
from app.services.assets.repository import AssetRepository
from app.common.service_runtime import ServiceClient

CRITICALITY = {"Low", "Medium", "High", "Critical"}
STATUSES = {"Active", "Inactive", "Under Maintenance"}
# The spec gives examples, not an exhaustive authoritative list.
TYPES = {"Server", "Workstation", "Database", "Application", "Network Device", "Cloud Resource"}
SEARCH_FIELDS = {"name", "asset_type", "ip_address", "department", "criticality"}
# Public fields, in model order; only these columns are ever exposed.
ASSET_FIELDS = tuple(Asset.__dataclass_fields__)


class AssetService:
    """Validate asset data and coordinate asset persistence.

    :ivar repo: Repository used to persist assets.
    :vartype repo: AssetRepository
    :ivar users: Client used to validate asset owners through the identity service.
    :vartype users: ServiceClient or None
    """

    _NO_CACHE = object()

    def __init__(self, repo=None, users=None, cache=_NO_CACHE):
        """Initialize the service with injectable repositories.

        :param repo: Optional asset repository.
        :type repo: AssetRepository or None
        :param users: Optional identity client (defaults to one built from the request).
        :type users: ServiceClient or None
        :param cache: Optional read cache; defaults to the app's ``asset_cache``
            (``None`` disables caching).
        :type cache: app.services.assets.cache.TTLCache or None
        """
        self.repo = repo if repo is not None else AssetRepository()
        self.users = users
        if cache is AssetService._NO_CACHE:
            cache = current_app.extensions.get("asset_cache") if has_app_context() else None
        self.cache = cache

    def _cached(self, key, loader):
        """Serve ``key`` from the read cache, loading and storing it on a miss.

        The outcome (HIT, MISS or BYPASS) is exposed as the ``X-Cache`` header.
        """
        if self.cache is None:
            outcome, value = "BYPASS", loader()
        else:
            hit, value = self.cache.get(key)
            outcome = "HIT" if hit else "MISS"
            if not hit:
                value = loader()
                self.cache.set(key, value)
        if has_request_context():
            g.asset_cache = outcome
        return value

    def _invalidate(self):
        """Clear cached reads after a successful write."""
        if self.cache is not None:
            self.cache.clear()

    def _existing(self, asset_id):
        """Uncached existence check used before writes."""
        if self.repo.get(asset_id) is None:
            raise ApiError(404, "Asset not found")

    @staticmethod
    def as_dict(row):
        """Convert an asset database row to a public dictionary.

        :param row: Asset database row.
        :type row: sqlite3.Row
        :returns: Public asset fields.
        :rtype: dict
        """
        # Sprint 2 optimization: read the model's fields straight from the row
        # instead of building a frozen dataclass and copying it into a second
        # dict (two allocations per row). Same keys, values and order.
        return {field: row[field] for field in ASSET_FIELDS}

    @staticmethod
    def require_object(data):
        """Require a JSON object as the request payload.

        :param data: Request payload to validate.
        :type data: object
        :raises ApiError: If the payload is not a dictionary.
        """
        if not isinstance(data, dict):
            raise ApiError(400, "A JSON object is required")

    @staticmethod
    def text(value, field):
        """Normalize a required text value.

        :param value: Value to validate.
        :type value: object
        :param field: Field name used in error messages.
        :type field: str
        :returns: Stripped text value.
        :rtype: str
        :raises ApiError: If the value is missing or blank.
        """
        if not isinstance(value, str) or not value.strip():
            raise ApiError(400, f"{field} must be a non-empty string")
        return value.strip()

    @staticmethod
    def validate_ip(value):
        """Normalize and validate an IPv4 or IPv6 address.

        :param value: IP address to validate.
        :type value: object
        :returns: Normalized IP address.
        :rtype: str
        :raises ApiError: If the value is not a valid IP address.
        """
        value = AssetService.text(value, "ip_address")
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ApiError(400, "Invalid IP address") from None

    @staticmethod
    def choice(value, field, allowed):
        """Validate a text value against an allowed set.

        :param value: Value to validate.
        :type value: object
        :param field: Field name used in error messages.
        :type field: str
        :param allowed: Accepted values.
        :type allowed: set[str]
        :returns: Validated value.
        :rtype: str
        :raises ApiError: If the value is not allowed.
        """
        value = AssetService.text(value, field)
        if value not in allowed:
            raise ApiError(400, f"Invalid {field}; expected one of: {', '.join(sorted(allowed))}")
        return value

    def owner(self, owner_id):
        """Validate that an asset owner exists.

        :param owner_id: Owner user primary key.
        :type owner_id: object
        :returns: Validated owner identifier.
        :rtype: int
        :raises ApiError: If the identifier is invalid or the owner is absent.
        """
        if type(owner_id) is not int or owner_id < 1:
            raise ApiError(400, "owner_id must be a positive integer")
        client = self.users if self.users is not None else ServiceClient()
        if not client.user_exists(owner_id):
            raise ApiError(404, "Asset owner not found")
        return owner_id

    def create(self, data):
        """Validate and create an asset from a request payload.

        :param data: Asset creation payload.
        :type data: dict
        :returns: Created public asset mapping.
        :rtype: dict
        :raises ApiError: If validation or database constraints fail.
        """
        self.require_object(data)
        allowed = set(AssetRepository.FIELDS)
        if set(data) - allowed:
            raise ApiError(400, "Unknown asset fields")
        required = {"name", "asset_type", "ip_address", "department", "owner_id", "criticality"}
        if not required.issubset(data):
            raise ApiError(400, "Missing required fields: " + ", ".join(sorted(required-set(data))))
        record = {
            "name": self.text(data["name"], "name"),
            "asset_type": self.choice(data["asset_type"], "asset_type", TYPES),
            "ip_address": self.validate_ip(data["ip_address"]),
            "operating_system": self.text(data["operating_system"], "operating_system") if data.get("operating_system") is not None else None,
            "department": self.text(data["department"], "department"),
            "owner_id": self.owner(data["owner_id"]),
            "location": self.text(data["location"], "location") if data.get("location") is not None else None,
            "criticality": self.choice(data["criticality"], "criticality", CRITICALITY),
            "status": self.choice(data.get("status", "Active"), "status", STATUSES),
        }
        try:
            created = self.as_dict(self.repo.create(record))
        except sqlite3.IntegrityError:
            raise ApiError(409, "Asset could not be created due to database constraints") from None
        self._invalidate()
        return created

    def get(self, asset_id):
        """Return one public asset representation.

        :param asset_id: Asset primary key.
        :type asset_id: int
        :returns: Public asset mapping.
        :rtype: dict
        :raises ApiError: If the asset does not exist.
        """
        def load():
            row = self.repo.get(asset_id)
            if row is None:
                # Raised inside the loader, so a 404 is never cached.
                raise ApiError(404, "Asset not found")
            return self.as_dict(row)
        return self._cached(("get", asset_id), load)

    def all(self):
        """Return all assets as public dictionaries.

        :returns: Public asset mappings.
        :rtype: list[dict]
        """
        return self._cached(("all",), lambda: [self.as_dict(row) for row in self.repo.list_all()])

    def update(self, asset_id, data):
        """Validate and apply an asset update.

        :param asset_id: Asset primary key.
        :type asset_id: int
        :param data: Fields to update.
        :type data: dict
        :returns: Updated public asset mapping.
        :rtype: dict
        :raises ApiError: If validation or database constraints fail.
        """
        self._existing(asset_id)
        self.require_object(data)
        if not data or set(data) - set(AssetRepository.UPDATABLE):
            raise ApiError(400, "Only name, owner_id, department, criticality and status may be updated")
        clean = {}
        for key, value in data.items():
            if key == "owner_id":
                clean[key] = self.owner(value)
            elif key == "criticality":
                clean[key] = self.choice(value, key, CRITICALITY)
            elif key == "status":
                clean[key] = self.choice(value, key, STATUSES)
            else:
                clean[key] = self.text(value, key)
        try:
            updated = self.as_dict(self.repo.update(asset_id, clean))
        except sqlite3.IntegrityError:
            raise ApiError(409, "Asset update violates database constraints") from None
        self._invalidate()
        return updated

    def delete(self, asset_id):
        """Delete an asset after confirming that it exists.

        :param asset_id: Asset primary key.
        :type asset_id: int
        :raises ApiError: If the asset is missing or referenced elsewhere.
        """
        self._existing(asset_id)
        try:
            self.repo.delete(asset_id)
        except sqlite3.IntegrityError:
            raise ApiError(409, "Cannot delete an asset referenced by incidents or vulnerabilities") from None
        self._invalidate()

    def search(self, params):
        """Validate search parameters and return matching assets.

        :param params: Query-string search parameters.
        :type params: dict
        :returns: Matching public asset mappings.
        :rtype: list[dict]
        :raises ApiError: If a search parameter or value is invalid.
        """
        if set(params) - SEARCH_FIELDS:
            raise ApiError(400, "Unsupported asset search parameter")
        filters = {}
        for key, value in params.items():
            if key == "criticality":
                filters[key] = self.choice(value, key, CRITICALITY)
            elif key == "asset_type":
                filters[key] = self.choice(value, key, TYPES)
            elif key == "ip_address":
                filters[key] = self.validate_ip(value)
            else:
                filters[key] = self.text(value, key)
        key = ("search",) + tuple(sorted(filters.items()))
        return self._cached(key, lambda: [self.as_dict(row) for row in self.repo.search(filters)])
