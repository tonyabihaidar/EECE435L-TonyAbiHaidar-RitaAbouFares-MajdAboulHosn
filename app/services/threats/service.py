"""Indicator validation, canonicalization, and threat business rules."""
import ipaddress
import re
import sqlite3
from app.common.notification_delivery import notification_event

from app.common.errors import ApiError
from app.common.service_runtime import audit_event, json_object, paginate, pagination_values, positive_id, text, utcnow
from app.services.threats.models import Threat
from app.services.threats.repository import ThreatRepository


THREAT_TYPES = {"IP Address", "Domain", "File Hash", "Malware Signature", "Other Indicators"}
SEVERITIES = {"Low", "Medium", "High", "Critical"}
CREATE_FIELDS = {"threat_type", "threat_value", "description", "severity", "source"}
UPDATE_FIELDS = {"description", "severity", "source"}
SEARCH_FIELDS = {"threat_type", "threat_value", "severity", "source"}
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
HEX_HASH = re.compile(r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})", re.ASCII)


def enum_value(value, field, choices):
    value = text(value, field, max_length=64)
    if value not in choices:
        raise ApiError(400, f"Invalid {field}; choose one of: {', '.join(sorted(choices))}")
    return value


def canonical_indicator(threat_type, value):
    """Normalize equivalent IP/domain/hash formats before duplicate checking.

    IPs accept IPv4/IPv6 without zone IDs. Domains require ASCII DNS labels
    (punycode may be supplied), at least two labels, and at most one optional
    trailing dot. Hexadecimal MD5, SHA-1, and SHA-256 hashes are supported.
    Signature/Other text preserves case after surrounding whitespace removal.
    """
    if threat_type == "Domain" and isinstance(value, str) and not value.isascii():
        raise ApiError(400, "Domain must use ASCII DNS labels; supply punycode for international names")
    value = text(value, "threat_value", max_length=2048)
    if threat_type == "IP Address":
        try:
            if "%" in value:
                raise ValueError("Zone IDs are not threat indicators")
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ApiError(400, "threat_value must be a valid IPv4 or IPv6 address without a zone ID") from None
    if threat_type == "Domain":
        if not value.isascii():
            raise ApiError(400, "Domain must use ASCII DNS labels; supply punycode for international names")
        domain = value.lower().removesuffix(".")
        labels = domain.split(".")
        if (len(domain) > 253 or len(labels) < 2 or labels[-1].isdigit()
                or any(not DNS_LABEL.fullmatch(label) for label in labels)):
            raise ApiError(400, "threat_value must be a domain with at least two valid DNS labels")
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            return domain
        raise ApiError(400, "Use IP Address for an IP indicator")
    if threat_type == "File Hash":
        if not HEX_HASH.fullmatch(value):
            raise ApiError(400, "File Hash must be hexadecimal MD5 (32), SHA-1 (40), or SHA-256 (64) characters")
        return value.lower()
    return value


class ThreatService:
    """Coordinate validated persistence and successful-change auditing."""

    def __init__(self, repo=None):
        self.repo = repo if repo is not None else ThreatRepository()

    @staticmethod
    def _public(row):
        # Select only public fields, without allocating an intermediate dataclass.
        return {field: row[field] for field in Threat.__dataclass_fields__}

    def create(self, data):
        json_object(data, allowed=CREATE_FIELDS, required=CREATE_FIELDS)
        threat_type = enum_value(data["threat_type"], "threat_type", THREAT_TYPES)
        clean = {
            "threat_type": threat_type,
            "threat_value": canonical_indicator(threat_type, data["threat_value"]),
            "description": text(data["description"], "description", max_length=4096),
            "severity": enum_value(data["severity"], "severity", SEVERITIES),
            "source": text(data["source"], "source", max_length=255),
            "date_added": utcnow(),
        }
        try:
            row = self.repo.create(clean)
        except sqlite3.IntegrityError as exc:
            if "UNIQUE" not in str(exc).upper():
                raise
            raise ApiError(409, "A threat with this type and canonical value already exists") from None
        audit_event("THREAT_CREATED", f"Created threat {row['id']}", related_service="threats")
        if row['severity'] == 'Critical':
            notification_event('CRITICAL_THREAT', row['id'], 'Critical')
        return self._public(row)

    @staticmethod
    def _filters(filters=None):
        clean = {}
        if filters:
            json_object(filters, allowed=SEARCH_FIELDS)
            for field, value in filters.items():
                if field == "threat_type":
                    clean[field] = enum_value(value, field, THREAT_TYPES)
                elif field == "severity":
                    clean[field] = enum_value(value, field, SEVERITIES)
                else:
                    clean[field] = text(value, field, max_length=2048 if field == "threat_value" else 255)
        return clean

    def list_threats(self, filters=None):
        return [self._public(row) for row in self.repo.list_all(self._filters(filters))]

    def page(self, filters=None):
        clean = self._filters(filters)
        page, size = pagination_values()
        rows = self.repo.list_all(clean, limit=size, offset=(page - 1) * size)
        return paginate([self._public(row) for row in rows], total=self.repo.count(clean))

    def get(self, threat_id):
        threat_id = positive_id(threat_id)
        row = self.repo.get_by_id(threat_id)
        if row is None:
            raise ApiError(404, "Threat not found")
        return self._public(row)

    def update(self, threat_id, data):
        previous = self.get(threat_id)
        json_object(data, allowed=UPDATE_FIELDS)
        if not data:
            raise ApiError(400, "Non-empty JSON object required")
        clean = {}
        for field, value in data.items():
            if field == "severity":
                clean[field] = enum_value(value, field, SEVERITIES)
            else:
                clean[field] = text(value, field, max_length=4096 if field == "description" else 255)
        row = self.repo.update(threat_id, clean)
        if row is None:
            raise ApiError(404, "Threat not found")
        result = self._public(row)
        audit_event("THREAT_UPDATED", f"Updated threat {threat_id}: {', '.join(sorted(clean))}", related_service="threats")
        if previous['severity'] != 'Critical' and result['severity'] == 'Critical':
            notification_event('CRITICAL_THREAT', threat_id, 'Critical')
        return result

    def delete(self, threat_id):
        self.get(threat_id)
        if not self.repo.delete(threat_id):
            raise ApiError(404, "Threat not found")
        audit_event("THREAT_DELETED", f"Deleted threat {threat_id}", related_service="threats")
