"""Rita Abou Fares: live cross-service security analytics for administrators/auditors."""
from collections import Counter
from datetime import timedelta

from app.services.reports.service import (
    INCIDENT_STATUSES, SEVERITIES, VULNERABILITY_STATUSES, ReportsService,
)


def security_analytics(days=7, client=None):
    reports = ReportsService(client)
    result = reports._base()
    end = reports._timestamp(result["generated_at"], "reports", "generated_at")
    # Calendar-day window: today and the preceding days-1 UTC dates.
    start = end.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)
    incidents = reports._collect("incidents", choices={"severity": SEVERITIES, "status": INCIDENT_STATUSES},
                                 timestamps=("created_at",))
    assets = reports._assets()
    vulnerabilities = reports._collect("vulnerabilities", choices={"severity": SEVERITIES, "status": VULNERABILITY_STATUSES})
    selected = [r for r in incidents if start <= reports._timestamp(r["created_at"], "incidents", "created_at") <= end]
    timeline = {(start + timedelta(days=n)).date().isoformat(): 0 for n in range(days)}
    affected = Counter()
    durations = []
    for record in selected:
        created = reports._timestamp(record["created_at"], "incidents", "created_at")
        timeline[created.date().isoformat()] += 1
        asset_id = record.get("asset_id")
        if type(asset_id) is not int or asset_id < 1:
            reports._invalid("incidents", "asset_id must be a positive integer")
        affected[asset_id] += 1
        resolved = record.get("resolved_at")
        if resolved is not None:
            when = reports._timestamp(resolved, "incidents", "resolved_at")
            if when < created or when > end:
                reports._invalid("incidents", "resolved_at must be between creation and generated_at")
            durations.append((when - created).total_seconds())
    names = {r["id"]: r.get("name") for r in assets}
    result.update(owner="Rita Abou Fares", window={"from": start.isoformat(), "to": end.isoformat(), "days": days, "timezone": "UTC"},
                  data_sources=["incidents API", "assets API", "vulnerabilities API"],
                  incident_count=len(selected), daily_incidents=timeline,
                  severity_distribution=reports._group(selected, "severity", SEVERITIES),
                  affected_assets=[{"asset_id": key, "name": names.get(key), "incident_count": value}
                                   for key, value in sorted(affected.items(), key=lambda pair: (-pair[1], pair[0]))],
                  mean_resolution_seconds=(sum(durations) / len(durations) if durations else None),
                  resolved_incidents_measured=len(durations),
                  vulnerability_count=len(vulnerabilities),
                  vulnerabilities_by_severity=reports._group(vulnerabilities, "severity", SEVERITIES),
                  open_critical_vulnerabilities=sum(r["severity"] == "Critical" and r["status"] not in {"Resolved", "Closed"}
                                                   for r in vulnerabilities))
    return result
