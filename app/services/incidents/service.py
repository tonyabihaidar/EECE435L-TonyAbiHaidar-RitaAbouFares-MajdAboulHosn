"""Validation, role checks, and incident lifecycle rules."""
import sqlite3
from app.common.errors import ApiError
from app.services.users.repository import UserRepository
from app.services.assets.repository import AssetRepository
from app.services.incidents.models import Incident, InvestigationNote
from app.services.incidents.repository import IncidentRepository

SEVERITIES = {"Low", "Medium", "High", "Critical"}
NEXT_STATUS = {
    "Open": "Under Investigation",
    "Under Investigation": "Mitigated",
    "Mitigated": "Resolved",
    "Resolved": "Closed",
    "Closed": None,
}


class IncidentService:
    def __init__(self, repo=None, users=None, assets=None):
        self.repo = repo if repo is not None else IncidentRepository()
        self.users = users if users is not None else UserRepository()
        self.assets = assets if assets is not None else AssetRepository()

    @staticmethod
    def _object(data):
        if not isinstance(data, dict):
            raise ApiError(400, "A JSON object is required")

    @staticmethod
    def _text(data, key):
        value = data.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ApiError(400, f"{key} must be a non-empty string")
        return value.strip()

    @staticmethod
    def _id(value, key):
        if type(value) is not int or value <= 0:
            raise ApiError(400, f"{key} must be a positive integer")
        return value

    def _existing(self, incident_id):
        row = self.repo.get(incident_id)
        if row is None:
            raise ApiError(404, "Incident not found")
        return row

    @staticmethod
    def _visible(row, actor):
        role = actor["role"]
        if role in ("Administrator", "Auditor"):
            return
        if role == "Regular User" and row["reporter_id"] == actor["id"]:
            return
        if role == "Security Analyst" and row["assigned_analyst_id"] == actor["id"]:
            return
        raise ApiError(403, "You do not have access to this incident")

    def _detail(self, row):
        result = Incident.from_row(row).to_dict()
        result["investigation_notes"] = [InvestigationNote.from_row(n).to_dict()
                                         for n in self.repo.notes(row["id"])]
        return result

    def create(self, data, actor):
        self._object(data)
        accepted = {"title", "description", "category", "severity", "reporter_id", "asset_id"}
        if set(data) - accepted:
            raise ApiError(400, "Unknown incident fields")
        title = self._text(data, "title")
        description = self._text(data, "description")
        category = self._text(data, "category")
        severity = self._text(data, "severity")
        if severity not in SEVERITIES:
            raise ApiError(400, "Invalid severity")
        reporter_id = self._id(data.get("reporter_id", actor["id"]), "reporter_id")
        if actor["role"] == "Regular User" and reporter_id != actor["id"]:
            raise ApiError(403, "Cannot report for another user")
        if self.users.get_by_id(reporter_id) is None:
            raise ApiError(404, "Reporter not found")
        asset_id = self._id(data.get("asset_id"), "asset_id")
        if self.assets.get(asset_id) is None:
            raise ApiError(404, "Affected asset not found")
        record = dict(title=title,description=description,category=category,
                      severity=severity,reporter_id=reporter_id,asset_id=asset_id)
        try:
            return self._detail(self.repo.create(record))
        except sqlite3.IntegrityError:
            raise ApiError(409, "Incident violates database constraints") from None

    def list_all(self):
        return [self._detail(row) for row in self.repo.list_all()]

    def get(self, incident_id, actor):
        row = self._existing(incident_id)
        self._visible(row, actor)
        return self._detail(row)

    def assign(self, incident_id, data):
        self._object(data)
        if set(data) != {"analyst_id"}:
            raise ApiError(400, "Provide analyst_id only")
        self._existing(incident_id)
        analyst_id = self._id(data["analyst_id"], "analyst_id")
        analyst = self.users.get_by_id(analyst_id)
        if analyst is None:
            raise ApiError(404, "Analyst not found")
        if analyst["role"] != "Security Analyst" or analyst["account_status"] != "Active":
            raise ApiError(400, "Assigned user must be an active Security Analyst")
        return self._detail(self.repo.assign(incident_id, analyst_id))

    def update_status(self, incident_id, data, actor):
        self._object(data)
        if set(data) != {"status"}:
            raise ApiError(400, "Provide status only")
        row = self._existing(incident_id)
        if actor["role"] == "Security Analyst" and row["assigned_analyst_id"] != actor["id"]:
            raise ApiError(403, "Only the assigned analyst may update this incident")
        target = self._text(data, "status")
        if NEXT_STATUS[row["status"]] != target:
            raise ApiError(400, f"Invalid transition from {row['status']} to {target}")
        return self._detail(self.repo.set_status(incident_id, target))

    def add_note(self, incident_id, data, actor):
        self._object(data)
        if set(data) != {"content"}:
            raise ApiError(400, "Provide content only")
        row = self._existing(incident_id)
        if actor["role"] == "Security Analyst" and row["assigned_analyst_id"] != actor["id"]:
            raise ApiError(403, "Only the assigned analyst may add notes")
        note = self._text(data, "content")
        result = self.repo.add_note(incident_id, actor["id"], note)
        return InvestigationNote.from_row(result).to_dict()
