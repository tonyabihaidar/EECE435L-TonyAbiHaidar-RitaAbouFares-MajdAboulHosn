# Enhancement: Security Response Recommendation — Majd Aboul Hosn

**Owner:** Majd Aboul Hosn · **Target service:** 9 Playbooks (uses 7 Vulnerabilities and Assets)
**Code:** `app/services/playbooks/recommendations.py`

## Endpoint

`POST /MajdAboulHosn/playbooks/recommendations` (Administrator, Security Analyst)

```json
{"incident_category": "Malware", "severity": "Critical", "asset_id": 1}
```

`asset_id` is optional. Response (shortened):

```json
{
  "priority": {"score": 100, "level": "P1", "respond_within_hours": 1,
               "factors": ["Critical incident severity: +80", "Critical asset criticality: +15",
                           "open vulnerability with CVSS 10.0: +10", "1 open Critical vulnerability: +2"]},
  "playbooks": [{"id": 1, "name": "Ransomware containment", "match_score": 90,
                 "reasons": ["same incident category", "same severity", "2 response action(s) ready"]}],
  "next_steps": ["Assign an analyst now; P1 incidents must be handled first.",
                 "Notify the owner of asset 1 (Critical criticality) and consider isolating it.",
                 "Remediate CVE-2024-3094 (CVSS 10.0, vulnerability 11) on the affected asset.",
                 "Step 1: Isolate host", "Step 2: Restore"],
  "context": {"asset": {"id": 1, "criticality": "Critical"},
              "vulnerabilities": {"open": 2, "critical": 1, "max_cvss": 10.0, "top": ["..."]},
              "sources": {"assets": "used", "vulnerabilities": "used"}}
}
```

## Data sources

| Data | Source | Access |
|---|---|---|
| Incident category and severity | request body | — |
| Asset criticality | Assets service `GET /TonyAbiHaidar/assets/{id}` | caller's token, `assets` circuit breaker |
| Open vulnerabilities on the asset | Service 7 `GET /MajdAboulHosn/vulnerabilities/search?asset_id=` | caller's token, `vulnerabilities` circuit breaker |
| Playbooks and their action counts | Service 9 database (deleted playbooks excluded) | local query |

If Assets or Vulnerabilities is down, the response is still 200, computed from
the remaining data, and `context.sources` shows `"unavailable"`. An unknown
`asset_id` returns 404.

## Rules

**Priority score (0–100)**

| Factor | Points |
|---|---|
| Incident severity | Low 10 · Medium 30 · High 55 · Critical 80 |
| Asset criticality | Low 0 · Medium 5 · High 10 · Critical 15 |
| Highest CVSS among open vulnerabilities | ≥ 9.0: +10 · ≥ 7.0: +5 |
| Open Critical vulnerabilities | +2 each, at most +10 |

The total is capped at 100. Level: **P1** ≥ 85 (respond within 1 h), **P2** ≥ 60 (4 h),
**P3** ≥ 35 (24 h), **P4** otherwise (72 h). Resolved and Closed vulnerabilities
do not count.

**Playbook match score**

| Factor | Points |
|---|---|
| Category | same (case-insensitive): +50 · shares a word: +25 |
| Severity | same: +30 · one level apart: +15 |
| Playbook has response actions | +10 |

Playbooks below 40 are not suggested. The top three are returned, with ties
broken by the number of actions. Next steps combine the priority, the asset,
the two worst open CVEs and the remaining steps of the best playbook. When no
playbook fits, the next step is to create one.

## Intended users

Security Analysts triaging a new incident (which playbook, how urgent, what
first) and Administrators checking playbook coverage: a category that keeps
producing "No suitable playbook exists" needs one. Every request is audited as
`RECOMMENDATION_GENERATED`.

## Tests

`tests/majd/playbooks/test_playbooks_recommendations.py`: the scoring rules
directly, then the endpoint against a local server standing in for Assets and
Service 7 (full context, no asset, dependencies down, unknown asset, deleted
playbooks, no match, roles, validation).
