"""Rita Abou Fares: bounded import from an operator-configured external feed.

The URL is never accepted from a request. Indicators are treated as inert text;
the importer never visits domains, IP addresses, or URLs supplied by the feed.
All records are validated before the first write. Existing indicators are kept.
"""
from flask import current_app

from app.common.errors import ApiError
from app.common.service_runtime import audit_event, json_object, request_json, text
from app.services.threats.service import (
    SEVERITIES, THREAT_TYPES, ThreatService, canonical_indicator, enum_value,
)

TYPES = {"ip": "IP Address", "domain": "Domain", "hash": "File Hash"}
LEVELS = {value.lower(): value for value in SEVERITIES}


def import_feed():
    config = current_app.config
    url = config.get("THREAT_FEED_URL")
    if not url:
        raise ApiError(503, "Threat feed is not configured")
    source = text(config.get("THREAT_FEED_SOURCE"), "feed source", max_length=255)
    data = request_json("GET", url, service="threat feed", max_bytes=256 * 1024)
    if not isinstance(data, dict) or not isinstance(data.get("indicators"), list):
        raise ApiError(502, "Threat feed must return an indicators array")
    records = data["indicators"]
    if len(records) > 1000:
        raise ApiError(502, "Threat feed exceeds 1000 indicators")
    clean = []
    for index, record in enumerate(records):
        try:
            json_object(record, allowed={"type", "value", "severity", "description"},
                        required={"type", "value", "severity", "description"})
            raw_type = text(record["type"], "type", 64)
            kind = TYPES.get(raw_type.lower(), raw_type)
            kind = enum_value(kind, "type", THREAT_TYPES)
            raw_level = text(record["severity"], "severity", 64)
            level = enum_value(LEVELS.get(raw_level.lower(), raw_level), "severity", SEVERITIES)
            clean.append(dict(threat_type=kind, threat_value=canonical_indicator(kind, record["value"]),
                              severity=level, description=text(record["description"], "description", 4096),
                              source=source))
        except ApiError:
            # Untrusted payload values and exception details stay out of the response.
            raise ApiError(502, f"Invalid threat feed record at index {index}; nothing imported") from None
    service = ThreatService()
    imported, duplicates = [], 0
    for record in clean:
        try:
            imported.append(service.create(record)["id"])
        except ApiError as exc:
            if exc.status != 409:
                raise
            duplicates += 1
    audit_event("THREAT_FEED_IMPORTED", f"Imported {len(imported)} indicators; {duplicates} duplicates", "threats")
    return {"source": source, "received": len(records), "imported": len(imported),
            "duplicates": duplicates, "threat_ids": imported}
