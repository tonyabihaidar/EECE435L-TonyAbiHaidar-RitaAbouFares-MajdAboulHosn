"""Audit validation, trusted ingestion and immutable-record operations."""
from datetime import date, datetime, timedelta, timezone
import re
from uuid import UUID, uuid4

from app.common.errors import ApiError
from app.common.service_runtime import ServiceClient, json_object, paginate, pagination_values, parse_timestamp, positive_id, text, utcnow
from app.services.audit_logs.models import AuditLog
from app.services.audit_logs.repository import AuditLogRepository

SEVERITIES = {"Information", "Warning", "Error", "Critical"}
RELATED_SERVICES = {"users", "assets", "incidents", "threats", "reports", "audit", "vulnerabilities", "notifications", "playbooks"}
PUBLIC_FIELDS = {"user_id", "action", "description", "severity", "related_service"}
INTERNAL_FIELDS = PUBLIC_FIELDS | {"event_id", "timestamp"}
SEARCH_FIELDS = {"user_id", "date", "from", "to", "action", "severity", "related_service"}
PAGE_FIELDS = {"page", "page_size"}
MAX_SQLITE_ID = (1 << 63) - 1


def timestamp_text(value):
    """Fixed-precision UTC storage makes chronological SQL comparisons safe."""
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def choice(value, field, allowed):
    clean = text(value, field, max_length=100)
    if clean not in allowed:
        raise ApiError(400, f"Invalid {field}; expected one of: {', '.join(sorted(allowed))}")
    return clean


def identifier(value, field):
    clean = positive_id(value, field)
    if clean > MAX_SQLITE_ID:
        raise ApiError(400, f"{field} is outside the supported integer range")
    return clean


class AuditLogService:
    def __init__(self, repo=None, client=None):
        self.repo = repo if repo is not None else AuditLogRepository()
        # Trusted ingestion has no caller bearer token and performs no identity lookup.
        self.client = client

    @staticmethod
    def as_dict(row):
        # All public fields are immutable scalars; dataclass deep-copy is unnecessary.
        return {field: row[field] for field in AuditLog.__dataclass_fields__}

    def _record(self, data, internal):
        allowed = INTERNAL_FIELDS if internal else PUBLIC_FIELDS
        json_object(data, allowed=allowed, required=allowed)
        user_id = data["user_id"]
        if user_id is None and internal:
            actor = None
        else:
            actor = identifier(user_id, "user_id")
        record = {
            "user_id": actor,
            "action": text(data["action"], "action", max_length=100),
            "description": text(data["description"], "description", max_length=2000),
            "severity": choice(data["severity"], "severity", SEVERITIES),
            "related_service": choice(data["related_service"], "related_service", RELATED_SERVICES),
        }
        if internal:
            raw_event_id = text(data["event_id"], "event_id", max_length=36)
            try:
                event_id = UUID(raw_event_id)
            except ValueError:
                raise ApiError(400, "event_id must be a UUID") from None
            if str(event_id) != raw_event_id.lower():
                raise ApiError(400, "event_id must use the standard hyphenated UUID format")
            record["event_id"] = str(event_id)
            record["timestamp"] = timestamp_text(parse_timestamp(data["timestamp"], "timestamp"))
        else:
            record["event_id"] = str(uuid4())
            record["timestamp"] = timestamp_text(parse_timestamp(utcnow(), "timestamp"))
            client = self.client if self.client is not None else ServiceClient()
            if not client.user_exists(actor):
                raise ApiError(404, "Log user not found")
        return record

    def create(self, data, internal=False):
        record, created = self.repo.create(self._record(data, internal))
        return self.as_dict(record), created

    def get(self, log_id):
        row = self.repo.get(identifier(log_id, "log_id"))
        if row is None:
            raise ApiError(404, "Log not found")
        return self.as_dict(row)

    def page(self, filters=None):
        page, size = pagination_values()
        records = self.repo.list_all(filters, limit=size, offset=(page - 1) * size)
        return paginate([self.as_dict(row) for row in records], total=self.repo.count(filters))

    def all(self, params, paged=False):
        if set(params) - PAGE_FIELDS:
            raise ApiError(400, "Unsupported log list parameter")
        return self.page() if paged else [self.as_dict(row) for row in self.repo.list_all()]

    def by_user(self, user_id, params, paged=False):
        if set(params) - PAGE_FIELDS:
            raise ApiError(400, "Unsupported user-log parameter")
        # This filters history; absent and deleted users legitimately return [].
        actor = identifier(user_id, "user_id")
        return (self.page({"user_id": actor}) if paged else
                [self.as_dict(row) for row in self.repo.list_all({"user_id": actor})])

    def search(self, params, paged=False):
        if set(params) - (SEARCH_FIELDS | PAGE_FIELDS):
            raise ApiError(400, "Unsupported log search parameter")
        filters = {}
        if "user_id" in params:
            raw_user_id = text(params["user_id"], "user_id", max_length=19)
            if not re.fullmatch(r"[0-9]+", raw_user_id):
                raise ApiError(400, "user_id must be a positive integer")
            filters["user_id"] = identifier(int(raw_user_id), "user_id")
        if "action" in params:
            filters["action"] = text(params["action"], "action", max_length=100)
        if "severity" in params:
            filters["severity"] = choice(params["severity"], "severity", SEVERITIES)
        if "related_service" in params:
            filters["related_service"] = choice(params["related_service"], "related_service", RELATED_SERVICES)
        if "date" in params:
            if "from" in params or "to" in params:
                raise ApiError(400, "Use date or from/to, not both")
            day = params["date"]
            if not isinstance(day, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
                raise ApiError(400, "date must be YYYY-MM-DD (UTC)")
            try:
                start_day = date.fromisoformat(day)
                start = datetime.combine(start_day, datetime.min.time(), tzinfo=timezone.utc)
                end = start + timedelta(days=1)
            except (ValueError, OverflowError):
                raise ApiError(400, "Invalid UTC date") from None
            filters["from"], filters["to"] = timestamp_text(start), timestamp_text(end)
        else:
            start = parse_timestamp(params["from"], "from") if "from" in params else None
            end = parse_timestamp(params["to"], "to") if "to" in params else None
            if start is not None and end is not None and start >= end:
                raise ApiError(400, "from must be earlier than to")
            if start is not None:
                filters["from"] = timestamp_text(start)
            if end is not None:
                filters["to"] = timestamp_text(end)
        return self.page(filters) if paged else [self.as_dict(row) for row in self.repo.list_all(filters)]

    def delete(self, log_id):
        self.get(log_id)
        self.repo.delete(log_id)
