"""Validation, role checks, and incident lifecycle rules."""
import sqlite3
from app.common.errors import ApiError
from app.common.service_runtime import ServiceClient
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
    """Validate incident requests and enforce lifecycle authorization rules.

    :ivar repo: Repository used to persist incidents and notes.
    :vartype repo: IncidentRepository
    :ivar client: Optional HTTP client for the identity and assets services; when
        omitted, one is built from the current request's bearer token.
    :vartype client: ServiceClient or None
    """

    def __init__(self, repo=None, client=None):
        """Initialize the service with an injectable repository and service client.

        :param repo: Optional incident repository.
        :type repo: IncidentRepository or None
        :param client: Optional identity/assets client.
        :type client: ServiceClient or None
        """
        self.repo = repo if repo is not None else IncidentRepository()
        self.client = client

    def _client(self):
        """Return the injected client, or one bound to the current request's token."""
        return self.client if self.client is not None else ServiceClient()

    @staticmethod
    def _object(data):
        """Require a JSON object payload.

        :param data: Request payload to validate.
        :type data: object
        :raises ApiError: If the payload is not a dictionary.
        """
        if not isinstance(data, dict):
            raise ApiError(400, "A JSON object is required")

    @staticmethod
    def _text(data, key):
        """Extract and normalize a required text field.

        :param data: Mapping containing the requested field.
        :type data: dict
        :param key: Field name to extract.
        :type key: str
        :returns: Stripped text value.
        :rtype: str
        :raises ApiError: If the value is missing or blank.
        """
        value = data.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ApiError(400, f"{key} must be a non-empty string")
        return value.strip()

    @staticmethod
    def _id(value, key):
        """Validate and return a positive integer identifier.

        :param value: Identifier value to validate.
        :type value: object
        :param key: Identifier field name for error messages.
        :type key: str
        :returns: The validated identifier.
        :rtype: int
        :raises ApiError: If the value is not positive.
        """
        if type(value) is not int or value <= 0:
            raise ApiError(400, f"{key} must be a positive integer")
        return value

    def _existing(self, incident_id):
        """Return an incident or raise a not-found API error.

        :param incident_id: Incident primary key.
        :type incident_id: int
        :returns: Matching incident row.
        :rtype: sqlite3.Row
        :raises ApiError: If the incident does not exist.
        """
        row = self.repo.get(incident_id)
        if row is None:
            raise ApiError(404, "Incident not found")
        return row

    @staticmethod
    def _visible(row, actor):
        """Ensure an actor is allowed to view the incident.

        :param row: Incident database row.
        :type row: sqlite3.Row
        :param actor: Authenticated user database row.
        :type actor: sqlite3.Row
        :raises ApiError: If the actor cannot view the incident.
        """
        role = actor["role"]
        if role in ("Administrator", "Auditor"):
            return
        if role == "Regular User" and row["reporter_id"] == actor["id"]:
            return
        if role == "Security Analyst" and row["assigned_analyst_id"] == actor["id"]:
            return
        raise ApiError(403, "You do not have access to this incident")

    def _detail(self, row, notes=None):
        """Serialize an incident together with its investigation notes.

        :param row: Incident database row.
        :type row: sqlite3.Row
        :param notes: Pre-fetched note rows; queried for this incident when omitted.
        :type notes: list[sqlite3.Row] or None
        :returns: Incident fields and serialized investigation notes.
        :rtype: dict
        """
        result = Incident.from_row(row).to_dict()
        if notes is None:
            notes = self.repo.notes(row["id"])
        result["investigation_notes"] = [InvestigationNote.from_row(n).to_dict() for n in notes]
        return result

    def create(self, data, actor):
        """Validate and create an incident reported by ``actor``.

        :param data: Incident creation payload.
        :type data: dict
        :param actor: Authenticated reporting user.
        :type actor: sqlite3.Row
        :returns: Created incident with investigation notes.
        :rtype: dict
        :raises ApiError: If validation, authorization, or related-record
            checks fail.
        """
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
        # The token already proves the actor exists; only an administrator can name
        # someone else, and that lookup is made through the identity service.
        if reporter_id != actor["id"] and not self._client().user_exists(reporter_id):
            raise ApiError(404, "Reporter not found")
        asset_id = self._id(data.get("asset_id"), "asset_id")
        if self._client().asset(asset_id) is None:
            raise ApiError(404, "Affected asset not found")
        record = dict(title=title,description=description,category=category,
                      severity=severity,reporter_id=reporter_id,asset_id=asset_id)
        try:
            return self._detail(self.repo.create(record))
        except sqlite3.IntegrityError:
            raise ApiError(409, "Incident violates database constraints") from None

    def list_all(self):
        """Return all incidents with their investigation notes.

        :returns: Detailed incident mappings.
        :rtype: list[dict]
        """
        # Two queries in total instead of one notes query per incident (N+1).
        notes = self.repo.notes_by_incident()
        return [self._detail(row, notes.get(row["id"], [])) for row in self.repo.list_all()]

    def get(self, incident_id, actor):
        """Return one incident after applying visibility rules.

        :param incident_id: Incident primary key.
        :type incident_id: int
        :param actor: Authenticated requesting user.
        :type actor: sqlite3.Row
        :returns: Detailed incident mapping.
        :rtype: dict
        :raises ApiError: If the incident is missing or inaccessible.
        """
        row = self._existing(incident_id)
        self._visible(row, actor)
        return self._detail(row)

    def assign(self, incident_id, data):
        """Assign an active Security Analyst to an incident.

        :param incident_id: Incident primary key.
        :type incident_id: int
        :param data: Payload containing ``analyst_id``.
        :type data: dict
        :returns: Updated detailed incident mapping.
        :rtype: dict
        :raises ApiError: If the incident, analyst, or payload is invalid.
        """
        self._object(data)
        if set(data) != {"analyst_id"}:
            raise ApiError(400, "Provide analyst_id only")
        self._existing(incident_id)
        analyst_id = self._id(data["analyst_id"], "analyst_id")
        analyst = self._client().user(analyst_id)
        if analyst is None:
            raise ApiError(404, "Analyst not found")
        if analyst["role"] != "Security Analyst" or analyst["account_status"] != "Active":
            raise ApiError(400, "Assigned user must be an active Security Analyst")
        return self._detail(self.repo.assign(incident_id, analyst_id))

    def update_status(self, incident_id, data, actor):
        """Advance an incident through its allowed status transition.

        :param incident_id: Incident primary key.
        :type incident_id: int
        :param data: Payload containing the target ``status``.
        :type data: dict
        :param actor: Authenticated requesting user.
        :type actor: sqlite3.Row
        :returns: Updated detailed incident mapping.
        :rtype: dict
        :raises ApiError: If authorization or lifecycle validation fails.
        """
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
        """Add an investigation note for an authorized actor.

        :param incident_id: Incident primary key.
        :type incident_id: int
        :param data: Payload containing note ``content``.
        :type data: dict
        :param actor: Authenticated note author.
        :type actor: sqlite3.Row
        :returns: Created investigation note mapping.
        :rtype: dict
        :raises ApiError: If authorization or payload validation fails.
        """
        self._object(data)
        if set(data) != {"content"}:
            raise ApiError(400, "Provide content only")
        row = self._existing(incident_id)
        if actor["role"] == "Security Analyst" and row["assigned_analyst_id"] != actor["id"]:
            raise ApiError(403, "Only the assigned analyst may add notes")
        note = self._text(data, "content")
        result = self.repo.add_note(incident_id, actor["id"], note)
        return InvestigationNote.from_row(result).to_dict()
