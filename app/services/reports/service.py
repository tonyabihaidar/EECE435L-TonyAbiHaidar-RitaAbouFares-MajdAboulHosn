"""Calculate reports from authenticated service APIs, never shared SQL tables."""
from collections import Counter
from datetime import timedelta

from flask import current_app

from app.common.errors import ApiError
from app.common.service_runtime import ServiceClient, parse_timestamp, utcnow


SEVERITIES = ("Low", "Medium", "High", "Critical")
INCIDENT_STATUSES = ("Open", "Under Investigation", "Mitigated", "Resolved", "Closed")
VULNERABILITY_STATUSES = ("Open", "Under Investigation", "In Progress", "Resolved", "Closed")
ASSET_TYPES = ("Server", "Workstation", "Database", "Application", "Network Device", "Cloud Resource")
THREAT_TYPES = ("IP Address", "Domain", "File Hash", "Malware Signature", "Other Indicators")
LOG_SEVERITIES = ("Information", "Warning", "Error", "Critical")


class ReportsService:
    """One report is a live read, with one captured UTC reference time.

    The API client must return every page of the caller-authorized collection.
    Upstream records are validated before calculation; unavailable dependencies
    and malformed responses are errors rather than invented empty collections.
    Service reads are sequential and do not constitute a distributed snapshot.
    """

    def __init__(self, client=None):
        if client is None:
            factory = current_app.config.get("SERVICE_CLIENT_FACTORY", ServiceClient)
            client = factory()
        self.client = client
        # Request-scoped, bounded memoization of pure UTC parsing work.
        self._timestamps = {}

    @staticmethod
    def _invalid(service, detail):
        raise ApiError(502, f"Invalid {service} service data: {detail}")

    def _collect(self, service, text_fields=(), choices=None, timestamps=()):
        records = self.client.collection(service)
        if not isinstance(records, list):
            self._invalid(service, "expected a collection of records")
        seen = set()
        for record in records:
            if not isinstance(record, dict):
                self._invalid(service, "each record must be an object")
            record_id = record.get("id")
            if type(record_id) is not int or record_id < 1:
                self._invalid(service, "id must be a positive integer")
            if record_id in seen:
                self._invalid(service, "duplicate record id in collection")
            seen.add(record_id)
            for field in text_fields:
                value = record.get(field)
                if not isinstance(value, str) or not value.strip():
                    self._invalid(service, f"{field} must be a non-empty string")
            for field, allowed in (choices or {}).items():
                if record.get(field) not in allowed:
                    self._invalid(service, f"invalid {field}")
            for field in timestamps:
                self._timestamp(record.get(field), service, field)
        return records

    def _timestamp(self, value, service, field):
        if isinstance(value, str) and value in self._timestamps:
            return self._timestamps[value]
        try:
            result = parse_timestamp(value, field)
        except (ApiError, TypeError, ValueError):
            self._invalid(service, f"{field} must be an ISO 8601 timestamp with timezone")
        if len(self._timestamps) >= 2048:
            self._timestamps.pop(next(iter(self._timestamps)))
        self._timestamps[value] = result
        return result

    @staticmethod
    def _group(records, field, values):
        """Include known zero-count categories only after a successful API read."""
        counts = Counter(record[field] for record in records)
        return {value: counts[value] for value in values}

    @staticmethod
    def _groups(records, first, first_values, second, second_values):
        """Compute two distributions in one traversal of validated records."""
        left = dict.fromkeys(first_values, 0)
        right = dict.fromkeys(second_values, 0)
        for row in records:
            left[row[first]] += 1
            right[row[second]] += 1
        return left, right

    @staticmethod
    def _base():
        return {"generated_at": utcnow()}

    def _recent(self, records, field, service, generated_at):
        end = self._timestamp(generated_at, "reports", "generated_at")
        start = end - timedelta(days=7)
        selected = []
        for row in records:
            when = self._timestamp(row.get(field), service, field)
            if start <= when <= end:
                selected.append((when, row))
        selected.sort(key=lambda item: (item[0], item[1]["id"]), reverse=True)
        window = {
            "from": start.isoformat().replace("+00:00", "Z"),
            "to": end.isoformat().replace("+00:00", "Z"),
            "inclusive": True,
        }
        return [row for _when, row in selected], window

    def _incidents(self):
        return self._collect("incidents", choices={"severity": SEVERITIES, "status": INCIDENT_STATUSES})

    def _assets(self):
        return self._collect("assets", choices={"criticality": SEVERITIES, "asset_type": ASSET_TYPES})

    def _threats(self):
        return self._collect("threats", choices={"severity": SEVERITIES, "threat_type": THREAT_TYPES},
                             timestamps=("date_added",))

    def _logs(self):
        records = self._collect("logs", text_fields=("action",),
                                choices={"severity": LOG_SEVERITIES}, timestamps=("timestamp",))
        for record in records:
            user_id = record.get("user_id")
            if "user_id" not in record or (user_id is not None and (type(user_id) is not int or user_id < 1)):
                self._invalid("logs", "user_id must be a positive integer or null")
        return records

    def summary(self):
        result = self._base()
        users = self._collect("users")
        assets = self._assets()
        incidents = self._incidents()
        threats = self._threats()
        logs = self._logs()
        recent, window = self._recent(logs, "timestamp", "logs", result["generated_at"])
        result.update(
            total_users=len(users), total_assets=len(assets), total_incidents=len(incidents),
            open_incidents=sum(row["status"] == "Open" for row in incidents),
            total_threats=len(threats), critical_threats=sum(row["severity"] == "Critical" for row in threats),
            recent_activities=recent, recent_window=window,
        )
        return result

    def incidents(self):
        result = self._base()
        records = self._incidents()
        severity, status = self._groups(records, "severity", SEVERITIES, "status", INCIDENT_STATUSES)
        result.update(total_incidents=len(records),
                      incidents_by_severity=severity, incidents_by_status=status)
        return result

    def assets(self):
        result = self._base()
        records = self._assets()
        result.update(total_assets=len(records),
                      critical_assets=sum(row["criticality"] == "Critical" for row in records),
                      assets_by_type=self._group(records, "asset_type", ASSET_TYPES))
        return result

    def threats(self):
        result = self._base()
        records = self._threats()
        recent, window = self._recent(records, "date_added", "threats", result["generated_at"])
        severity, kind = self._groups(records, "severity", SEVERITIES, "threat_type", THREAT_TYPES)
        result.update(total_threats=len(records),
                      threats_by_severity=severity, threats_by_type=kind,
                      recent_threats=recent, recent_window=window)
        return result

    def vulnerabilities(self):
        result = self._base()
        records = self._collect("vulnerabilities", choices={"severity": SEVERITIES, "status": VULNERABILITY_STATUSES})
        critical = [row for row in records if row["severity"] == "Critical"]
        critical.sort(key=lambda row: row["id"])
        severity, status = self._groups(records, "severity", SEVERITIES, "status", VULNERABILITY_STATUSES)
        result.update(total_vulnerabilities=len(records),
                      vulnerabilities_by_severity=severity, vulnerabilities_by_status=status,
                      critical_vulnerabilities=critical,
                      critical_vulnerability_count=len(critical))
        return result

    def activity(self):
        result = self._base()
        records = self._logs()
        counts = Counter(row["action"] for row in records)
        ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
        result.update(
            total_activities=len(records),
            login_attempts=counts["LOGIN_SUCCESS"] + counts["LOGIN_FAILURE"],
            failed_login_attempts=counts["LOGIN_FAILURE"],
            most_performed_actions=[{"action": action, "count": count} for action, count in ranked],
        )
        return result
