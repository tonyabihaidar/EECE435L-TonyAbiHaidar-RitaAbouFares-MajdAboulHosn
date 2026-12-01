"""Security Response Recommendation (Sprint 2 enhancement) - Majd Aboul Hosn.

Part 1 checks the scoring rules directly. Part 2 calls the endpoint with a real
local server standing in for Assets and Service 7 (Vulnerabilities).
"""
from types import SimpleNamespace

import pytest

from app.database.connection import get_db
from app.services.playbooks import create_app
from app.services.playbooks.recommendations import match, next_steps, priority, rank
from majd_testing import auth, fake_identity, seed_identity_tables
from stubs import running_stub

BASE = '/MajdAboulHosn/playbooks'
RECOMMEND = BASE + '/recommendations'


def vuln(id, cvss, severity, status='Open', asset_id=1, cve='CVE-2024-3094'):
    return dict(id=id, cve_id=cve, cvss_score=cvss, severity=severity, status=status, asset_id=asset_id)


# ---------------------------------------------------------------- rules

@pytest.mark.parametrize('severity,expected,level,hours', [('Low', 10, 'P4', 72), ('Medium', 30, 'P4', 72),
                                                          ('High', 55, 'P3', 24), ('Critical', 80, 'P2', 4)])
def test_priority_from_severity_alone(severity, expected, level, hours):
    result = priority(severity)
    assert (result['score'], result['level'], result['respond_within_hours']) == (expected, level, hours)
    assert result['factors'] == [f'{severity} incident severity: +{expected}']


def test_priority_adds_asset_and_vulnerability_context():
    result = priority('High', {'criticality': 'Critical'}, [vuln(1, 9.8, 'Critical'), vuln(2, 7.5, 'High')])
    assert result['score'] == 55 + 15 + 10 + 2 and result['level'] == 'P2'
    assert len(result['factors']) == 4


def test_only_open_vulnerabilities_count():
    closed = [vuln(1, 10.0, 'Critical', status='Resolved'), vuln(2, 9.9, 'Critical', status='Closed')]
    assert priority('Medium', None, closed)['score'] == 30


@pytest.mark.parametrize('cvss,bonus', [(6.9, 0), (7.0, 5), (8.9, 5), (9.0, 10)])
def test_cvss_thresholds(cvss, bonus):
    assert priority('Low', None, [vuln(1, cvss, 'Medium')])['score'] == 10 + bonus


def test_score_is_capped_and_reaches_p1():
    many = [vuln(i, 10.0, 'Critical') for i in range(1, 9)]
    result = priority('Critical', {'criticality': 'Critical'}, many)
    assert result['score'] == 100 and result['level'] == 'P1' and result['respond_within_hours'] == 1


def playbook(id, category, severity, actions=1):
    return dict(id=id, name=f'Playbook {id}', incident_category=category, severity=severity, action_count=actions)


@pytest.mark.parametrize('category,severity,actions,score', [
    ('Malware', 'High', 2, 90), ('malware ', 'High', 0, 80), ('Malware outbreak', 'High', 1, 65),
    ('Malware', 'Critical', 1, 75), ('Malware', 'Low', 1, 60), ('Phishing', 'High', 1, 40), ('Phishing', 'Low', 0, 0)])
def test_match_score(category, severity, actions, score):
    assert match(playbook(1, category, severity, actions), 'Malware', 'High')[0] == score


def test_rank_orders_filters_and_limits():
    candidates = [playbook(1, 'Phishing', 'Low'), playbook(2, 'Malware', 'Medium', 0), playbook(3, 'Malware', 'High'),
                  playbook(4, 'Malware', 'High', 5), playbook(5, 'Malware infection', 'High'), playbook(6, 'Malware', 'Low')]
    ranked = rank(candidates, 'Malware', 'High')
    # 4: 50+30+10=90 with 5 actions beats 3: 90 with 1 action; 5: 25+30+10=65 with an action beats
    # 2: 50+15+0=65 without one; 6: 50+0+10=60 is fifth; 1: 0+0+10=10 is below the 40 threshold.
    assert [p['id'] for p in ranked] == [4, 3, 5]
    assert [p['match_score'] for p in ranked] == [90, 90, 65]
    assert ranked[0]['reasons'] == ['same incident category', 'same severity', '5 response action(s) ready']


def test_next_steps_without_a_playbook():
    steps = next_steps('Insider threat', 'P4', None, [], [])
    assert steps == ['No suitable playbook exists for "Insider threat"; create one and record the steps taken.']


# ------------------------------------------------------------ endpoint

@pytest.fixture
def service9(tmp_path):
    with running_stub() as stub:
        app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 's9.db'), 'AUDIT_ENABLED': True,
                          'AUDIT_OUTBOX': str(tmp_path / 'o.db'), 'AUDIT_SENDER': (events := []).append,
                          'IDENTITY_RESOLVER': fake_identity, 'HTTP_TIMEOUT': 5,
                          'SERVICE_URLS': {'assets': stub.url + '/TonyAbiHaidar/assets',
                                           'vulnerabilities': stub.url + '/MajdAboulHosn/vulnerabilities'}})
        with app.app_context():
            seed_identity_tables(get_db())
        assert app.test_cli_runner().invoke(args=['init-db', '--backup', str(tmp_path / 'b.db')]).exit_code == 0
        client = app.test_client()
        for name, category, severity, steps in (('Ransomware containment', 'Malware', 'Critical', ['Isolate host', 'Restore']),
                                                ('Malware cleanup', 'Malware', 'High', ['Scan host']),
                                                ('Phishing triage', 'Phishing', 'Medium', [])):
            body = dict(name=name, description=name + ' procedure', incident_category=category, severity=severity)
            created = client.post(BASE, json=body, headers=auth()).get_json()
            for number, step in enumerate(steps, 1):
                client.post(f"{BASE}/{created['id']}/actions", headers=auth(),
                            json={'action_description': step, 'step_number': number})
        yield SimpleNamespace(client=client, stub=stub, events=events)


def test_recommendation_with_full_context(service9):
    service9.stub.vulnerabilities = [vuln(11, 10.0, 'Critical'), vuln(12, 7.5, 'High', cve='CVE-2023-4863'),
                                     vuln(13, 9.9, 'Critical', status='Closed'), vuln(14, 8.0, 'High', asset_id=2)]
    response = service9.client.post(RECOMMEND, headers=auth('analyst'),
                                    json={'incident_category': 'Malware', 'severity': 'Critical', 'asset_id': 1})
    body = response.get_json()
    assert response.status_code == 200, body
    # 80 Critical + 15 Critical asset + 10 CVSS 10.0 + 2 one open Critical = 107, capped at 100
    assert body['priority']['score'] == 100 and body['priority']['level'] == 'P1'
    assert [p['name'] for p in body['playbooks']] == ['Ransomware containment', 'Malware cleanup']
    assert body['context']['sources'] == {'assets': 'used', 'vulnerabilities': 'used'}
    assert body['context']['vulnerabilities']['open'] == 2 and body['context']['vulnerabilities']['max_cvss'] == 10.0
    assert body['next_steps'][:3] == ['Assign an analyst now; P1 incidents must be handled first.',
                                      'Notify the owner of asset 1 (Critical criticality) and consider isolating it.',
                                      'Remediate CVE-2024-3094 (CVSS 10.0, vulnerability 11) on the affected asset.']
    assert 'Step 1: Isolate host' in body['next_steps']
    assert service9.events[-1]['action'] == 'RECOMMENDATION_GENERATED'


def test_recommendation_without_asset_uses_rules_only(service9):
    body = service9.client.post(RECOMMEND, headers=auth(), json={'incident_category': 'Phishing', 'severity': 'Medium'}).get_json()
    assert body['priority']['level'] == 'P4' and body['playbooks'][0]['name'] == 'Phishing triage'
    assert body['context'] == {'asset': None, 'sources': {'assets': 'not requested', 'vulnerabilities': 'not requested'},
                               'vulnerabilities': {'open': 0, 'critical': 0, 'max_cvss': None, 'top': []}}
    assert service9.stub.hits['assets'] == 0


def test_dependencies_down_still_answers(service9):
    service9.stub.down_for = {'assets', 'vulnerabilities'}
    response = service9.client.post(RECOMMEND, headers=auth(),
                                    json={'incident_category': 'Malware', 'severity': 'High', 'asset_id': 1})
    body = response.get_json()
    assert response.status_code == 200
    assert body['context']['sources'] == {'assets': 'unavailable', 'vulnerabilities': 'unavailable'}
    assert body['priority']['score'] == 55 and body['playbooks'][0]['name'] == 'Malware cleanup'


def test_unknown_asset_is_404(service9):
    response = service9.client.post(RECOMMEND, headers=auth(),
                                    json={'incident_category': 'Malware', 'severity': 'High', 'asset_id': 77})
    assert response.status_code == 404 and response.get_json()['message'] == 'Asset not found'


def test_deleted_playbooks_are_not_recommended(service9):
    service9.client.delete(BASE + '/1', headers=auth())
    body = service9.client.post(RECOMMEND, headers=auth(), json={'incident_category': 'Malware', 'severity': 'Critical'}).get_json()
    assert [p['name'] for p in body['playbooks']] == ['Malware cleanup']


def test_no_matching_playbook_suggests_creating_one(service9):
    body = service9.client.post(RECOMMEND, headers=auth(), json={'incident_category': 'Insider threat', 'severity': 'Low'}).get_json()
    assert body['playbooks'] == [] and body['next_steps'][-1].startswith('No suitable playbook exists')


@pytest.mark.parametrize('role,status', [('auditor', 403), ('regular', 403), ('nobody', 401)])
def test_only_administrators_and_analysts(service9, role, status):
    response = service9.client.post(RECOMMEND, headers=auth(role), json={'incident_category': 'Malware', 'severity': 'High'})
    assert response.status_code == status


@pytest.mark.parametrize('body', [None, {}, {'incident_category': 'Malware'}, {'incident_category': 'Malware', 'severity': 'Severe'},
                                  {'incident_category': '', 'severity': 'High'},
                                  {'incident_category': 'Malware', 'severity': 'High', 'asset_id': 0},
                                  {'incident_category': 'Malware', 'severity': 'High', 'extra': 1}])
def test_invalid_requests(service9, body):
    response = service9.client.post(RECOMMEND, headers=auth(), json=body)
    assert response.status_code == 400 and response.get_json()['status'] == 'error'
