"""Asset validation, authorization policy and CRUD operations."""
import ipaddress
import sqlite3
from app.common.errors import ApiError
from app.services.assets.models import Asset
from app.services.assets.repository import AssetRepository
from app.services.users.repository import UserRepository

CRITICALITY = {"Low", "Medium", "High", "Critical"}
STATUSES = {"Active", "Inactive", "Under Maintenance"}
# The spec gives examples, not an exhaustive authoritative list.
TYPES = {"Server", "Workstation", "Database", "Application", "Network Device", "Cloud Resource"}
SEARCH_FIELDS = {"name", "asset_type", "ip_address", "department", "criticality"}


class AssetService:
    def __init__(self, repo=None, users=None):
        self.repo = repo if repo is not None else AssetRepository()
        self.users = users if users is not None else UserRepository()

    @staticmethod
    def as_dict(row):
        return Asset.from_row(row).to_dict()

    @staticmethod
    def require_object(data):
        if not isinstance(data, dict):
            raise ApiError(400, "A JSON object is required")

    @staticmethod
    def text(value, field):
        if not isinstance(value, str) or not value.strip():
            raise ApiError(400, f"{field} must be a non-empty string")
        return value.strip()

    @staticmethod
    def validate_ip(value):
        value = AssetService.text(value, "ip_address")
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ApiError(400, "Invalid IP address") from None

    @staticmethod
    def choice(value, field, allowed):
        value = AssetService.text(value, field)
        if value not in allowed:
            raise ApiError(400, f"Invalid {field}; expected one of: {', '.join(sorted(allowed))}")
        return value

    def owner(self, owner_id):
        if type(owner_id) is not int or owner_id < 1:
            raise ApiError(400, "owner_id must be a positive integer")
        if self.users.get_by_id(owner_id) is None:
            raise ApiError(404, "Asset owner not found")
        return owner_id

    def create(self, data):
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
            return self.as_dict(self.repo.create(record))
        except sqlite3.IntegrityError:
            raise ApiError(409, "Asset could not be created due to database constraints") from None

    def get(self, asset_id):
        row = self.repo.get(asset_id)
        if row is None:
            raise ApiError(404, "Asset not found")
        return self.as_dict(row)

    def all(self):
        return [self.as_dict(row) for row in self.repo.list_all()]

    def update(self, asset_id, data):
        self.get(asset_id)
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
            return self.as_dict(self.repo.update(asset_id, clean))
        except sqlite3.IntegrityError:
            raise ApiError(409, "Asset update violates database constraints") from None

    def delete(self, asset_id):
        self.get(asset_id)
        try:
            self.repo.delete(asset_id)
        except sqlite3.IntegrityError:
            raise ApiError(409, "Cannot delete an asset referenced by incidents or vulnerabilities") from None

    def search(self, params):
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
        return [self.as_dict(row) for row in self.repo.search(filters)]
