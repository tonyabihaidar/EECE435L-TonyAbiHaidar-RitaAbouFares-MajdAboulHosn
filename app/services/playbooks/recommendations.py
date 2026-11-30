"""Security Response Recommendation for Service 9 (Sprint 2 enhancement) - Majd Aboul Hosn.

POST /MajdAboulHosn/playbooks/recommendations
    {"incident_category": "Malware", "severity": "High", "asset_id": 1}   (asset_id optional)

Data used
    - the incident's category and severity (request body);
    - the affected asset's criticality, from the Assets service (caller's token);
    - that asset's vulnerabilities, from Service 7 (caller's token);
    - this service's playbooks and how many response actions each has.
Assets and Vulnerabilities are called through circuit breakers. If either is
unavailable the recommendation is still produced from the remaining data and
``context.sources`` says what was missing.

Rules (all deterministic, so every result can be explained)
    Priority score 0-100 = severity base (Low 10, Medium 30, High 55, Critical 80)
                         + asset criticality (Low 0, Medium 5, High 10, Critical 15)
                         + highest open CVSS (>= 9.0: +10, >= 7.0: +5)
                         + 2 per open Critical vulnerability (at most +10)
    Level: P1 >= 85 (respond within 1 h), P2 >= 60 (4 h), P3 >= 35 (24 h), else P4 (72 h).

    Playbook match score = category  (same: +50, overlapping words: +25)
                         + severity  (same: +30, one level apart: +15)
                         + has response actions: +10
    Playbooks scoring below 40 are not recommended; the top three are returned.
"""
import re

from flask import current_app, g

from app.common.errors import ApiError
from app.common.majd_breaker import breaker
from app.common.service_runtime import (ServiceClient, audit_event, json_object, positive_id,
                                        request_json, text)

SEVERITY_ORDER = ['Low', 'Medium', 'High', 'Critical']
SEVERITY_BASE = {'Low': 10, 'Medium': 30, 'High': 55, 'Critical': 80}
CRITICALITY_BONUS = {'Low': 0, 'Medium': 5, 'High': 10, 'Critical': 15}
LEVELS = [(85, 'P1', 1), (60, 'P2', 4), (35, 'P3', 24), (0, 'P4', 72)]
MIN_MATCH = 40
OPEN_STATUSES = {'Open', 'Under Investigation', 'In Progress'}
FIELDS = {'incident_category', 'severity', 'asset_id'}


# ------------------------------------------------------------ pure rules

def words(value):
    return set(re.findall(r'[a-z0-9]+', value.lower()))


def priority(severity, asset=None, vulnerabilities=()):
    """Return the priority score, level, deadline and the factors that produced it."""
    factors = [f'{severity} incident severity: +{SEVERITY_BASE[severity]}']
    score = SEVERITY_BASE[severity]
    if asset and asset.get('criticality') in CRITICALITY_BONUS:
        bonus = CRITICALITY_BONUS[asset['criticality']]
        score += bonus
        factors.append(f"{asset['criticality']} asset criticality: +{bonus}")
    open_items = [v for v in vulnerabilities if v.get('status') in OPEN_STATUSES]
    top_cvss = max((float(v['cvss_score']) for v in open_items), default=None)
    if top_cvss is not None and top_cvss >= 7.0:
        bonus = 10 if top_cvss >= 9.0 else 5
        score += bonus
        factors.append(f'open vulnerability with CVSS {top_cvss:.1f}: +{bonus}')
    critical = sum(1 for v in open_items if v.get('severity') == 'Critical')
    if critical:
        bonus = min(10, 2 * critical)
        score += bonus
        factors.append(f'{critical} open Critical vulnerabilit{"y" if critical == 1 else "ies"}: +{bonus}')
    score = min(score, 100)
    level, hours = next((name, h) for floor, name, h in LEVELS if score >= floor)
    return dict(score=score, level=level, respond_within_hours=hours, factors=factors)


def match(playbook, category, severity):
    """Score one playbook against the incident and say why."""
    score, reasons = 0, []
    if playbook['incident_category'].strip().lower() == category.lower():
        score += 50
        reasons.append('same incident category')
    elif words(playbook['incident_category']) & words(category):
        score += 25
        reasons.append('related incident category')
    distance = abs(SEVERITY_ORDER.index(playbook['severity']) - SEVERITY_ORDER.index(severity))
    if distance == 0:
        score += 30
        reasons.append('same severity')
    elif distance == 1:
        score += 15
        reasons.append('adjacent severity')
    if playbook['action_count']:
        score += 10
        reasons.append(f"{playbook['action_count']} response action(s) ready")
    return score, reasons


def rank(playbooks, category, severity, limit=3):
    ranked = []
    for playbook in playbooks:
        score, reasons = match(playbook, category, severity)
        if score >= MIN_MATCH:
            ranked.append(dict(id=playbook['id'], name=playbook['name'],
                               incident_category=playbook['incident_category'], severity=playbook['severity'],
                               action_count=playbook['action_count'], match_score=score, reasons=reasons))
    ranked.sort(key=lambda item: (-item['match_score'], -item['action_count'], item['id']))
    return ranked[:limit]


def next_steps(category, level, asset, vulnerabilities, best_actions):
    steps = []
    if level in ('P1', 'P2'):
        steps.append(f'Assign an analyst now; {level} incidents must be handled first.')
    if asset and asset.get('criticality') in ('High', 'Critical'):
        steps.append(f"Notify the owner of asset {asset['id']} ({asset['criticality']} criticality) "
                     'and consider isolating it.')
    open_items = sorted((v for v in vulnerabilities if v.get('status') in OPEN_STATUSES),
                        key=lambda v: -float(v['cvss_score']))
    for item in open_items[:2]:
        steps.append(f"Remediate {item['cve_id']} (CVSS {float(item['cvss_score']):.1f}, "
                     f"vulnerability {item['id']}) on the affected asset.")
    if best_actions:
        steps.extend(f"Step {a['step_number']}: {a['action_description']}" for a in best_actions[:3])
    else:
        steps.append(f'No suitable playbook exists for "{category}"; create one and record the steps taken.')
    return steps


# ---------------------------------------------------- context from services

def _fetch(name, url):
    """GET through the named breaker; None plus a reason when the dependency cannot help."""
    try:
        return breaker(name).call(request_json, 'GET', url, token=ServiceClient().token, service=name), 'used'
    except ApiError as exc:
        if exc.status == 404:
            raise ApiError(404, 'Asset not found') from None
        if exc.status in (401, 403):
            return None, 'not permitted for this caller'
        return None, 'unavailable'


def context_for(asset_id):
    sources = {'assets': 'not requested', 'vulnerabilities': 'not requested'}
    if asset_id is None:
        return None, [], sources
    urls = current_app.config['SERVICE_URLS']
    asset = None
    if urls.get('assets'):
        asset, sources['assets'] = _fetch('assets', urls['assets'].rstrip('/') + f'/{asset_id}')
    else:
        sources['assets'] = 'not configured'
    vulnerabilities = []
    if urls.get('vulnerabilities'):
        found, sources['vulnerabilities'] = _fetch(
            'vulnerabilities', urls['vulnerabilities'].rstrip('/') + f'/search?asset_id={asset_id}&page_size=500')
        if isinstance(found, dict) and isinstance(found.get('items'), list):
            vulnerabilities = [v for v in found['items'] if isinstance(v, dict) and 'cvss_score' in v]
        elif found is not None:
            sources['vulnerabilities'] = 'invalid answer'
    else:
        sources['vulnerabilities'] = 'not configured'
    if asset is not None and not isinstance(asset, dict):
        asset, sources['assets'] = None, 'invalid answer'
    return asset, vulnerabilities, sources


# ---------------------------------------------------------------- endpoint

def recommend(repo, data):
    json_object(data, allowed=FIELDS, required={'incident_category', 'severity'})
    category = text(data['incident_category'], 'incident_category', 100)
    severity = text(data['severity'], 'severity', 64)
    if severity not in SEVERITY_BASE:
        raise ApiError(400, 'Invalid severity; choose one of: ' + ', '.join(SEVERITY_ORDER))
    asset_id = positive_id(data['asset_id'], 'asset_id') if data.get('asset_id') is not None else None

    asset, vulnerabilities, sources = context_for(asset_id)
    result = priority(severity, asset, vulnerabilities)
    playbooks = rank(repo.list_with_action_counts(), category, severity)
    best_actions = [a for a in repo.actions(playbooks[0]['id']) if a['status'] != 'Completed'] if playbooks else []
    open_items = [v for v in vulnerabilities if v.get('status') in OPEN_STATUSES]
    summary = dict(open=len(open_items), critical=sum(1 for v in open_items if v.get('severity') == 'Critical'),
                   max_cvss=max((float(v['cvss_score']) for v in open_items), default=None),
                   top=[dict(id=v['id'], cve_id=v['cve_id'], cvss_score=v['cvss_score'], severity=v['severity'],
                             status=v['status'])
                        for v in sorted(open_items, key=lambda v: -float(v['cvss_score']))[:5]])
    audit_event('RECOMMENDATION_GENERATED',
                f"Recommended {result['level']} for {severity} {category}"
                + (f' on asset {asset_id}' if asset_id else ''))
    return dict(
        incident=dict(incident_category=category, severity=severity, asset_id=asset_id),
        priority=result,
        playbooks=playbooks,
        next_steps=next_steps(category, result['level'], asset, vulnerabilities, best_actions),
        context=dict(asset=dict(id=asset['id'], criticality=asset.get('criticality')) if asset else None,
                     vulnerabilities=summary, sources=sources),
        requested_by=g.current_user['id'])
