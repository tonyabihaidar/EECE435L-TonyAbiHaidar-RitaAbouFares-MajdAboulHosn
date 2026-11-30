"""The Sprint 2 optimizations must not change any response - Majd Aboul Hosn.

For each optimized endpoint the new code path is compared, on the same seeded
database and the same query strings, with the original Sprint 1 computation
(every matching record through service_runtime.paginate / one history query per
action). Any difference in items, order, totals or next links fails the test.
"""
import sqlite3

import pytest
from flask import g

from app.common.majd_paging import page_params, page_response
from app.common.service_runtime import paginate
from app.database.connection import get_db
from majd_testing import seed_identity_tables

SEVERITIES = ['Low', 'Medium', 'High', 'Critical']
QUERIES = ['', '?page=2', '?page_size=7', '?page=3&page_size=25', '?page=40&page_size=10', '?page_size=500',
           '?severity=Critical', '?severity=High&page=2&page_size=9', '?status=Open&page_size=13']


def stamp(i):
    # Repeated timestamps on purpose: ties must still be ordered by id the same way.
    return f'2026-03-{1 + i // 40 % 28:02d}T10:00:00.000000Z'


@pytest.fixture
def vulnerabilities_app(tmp_path):
    from app.services.vulnerabilities import create_app
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'v.db'), 'AUDIT_ENABLED': False})
    with app.app_context():
        seed_identity_tables(get_db())
    app.test_cli_runner().invoke(args=['init-db'])
    with sqlite3.connect(tmp_path / 'v.db') as db:
        db.executemany('INSERT INTO vulnerabilities(title,description,cve_id,cvss_score,severity,asset_id,discovery_source,'
                       'status,created_at) VALUES(?,?,?,?,?,1,?,?,?)',
                       [(f'F{i}', 'd', f'CVE-2024-{i:04d}', i % 11, SEVERITIES[i % 4], 's',
                         'Open' if i % 3 else 'In Progress', stamp(i)) for i in range(257)])
    return app


@pytest.mark.parametrize('query', QUERIES)
def test_vulnerability_pages_match_the_original(vulnerabilities_app, query):
    from app.services.vulnerabilities.service import VulnerabilityService
    filters = {k: v for k, v in (p.split('=') for p in query[1:].split('&') if p) if k not in ('page', 'page_size')}
    with vulnerabilities_app.test_request_context('/MajdAboulHosn/vulnerabilities/search' + query):
        original = paginate(VulnerabilityService().list_all(filters))
        optimized = page_response(*VulnerabilityService().page(filters, page_params))
    assert optimized == original


@pytest.fixture
def notifications_app(tmp_path):
    from app.services.notifications import create_app
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'n.db'), 'AUDIT_ENABLED': False})
    with app.app_context():
        seed_identity_tables(get_db())
    app.test_cli_runner().invoke(args=['init-db'])
    with sqlite3.connect(tmp_path / 'n.db') as db:
        db.executemany('INSERT INTO notifications(user_id,title,message,notification_type,severity,status,created_at,read_at) '
                       'VALUES(?,?,?,?,?,?,?,?)',
                       [(2 if i % 5 else 4, f'T{i}', 'm', 'Security Alert', SEVERITIES[i % 4],
                         'Read' if i % 7 == 0 else 'Unread', stamp(i), stamp(i) if i % 7 == 0 else None) for i in range(263)])
    return app


@pytest.mark.parametrize('query', [q.replace('status=Open', 'status=Unread') for q in QUERIES])
@pytest.mark.parametrize('role,user_id', [('Security Analyst', 2), ('Administrator', 1)])
def test_notification_search_pages_match_the_original(notifications_app, query, role, user_id):
    from app.services.notifications.service import NotificationService
    filters = {k: v for k, v in (p.split('=') for p in query[1:].split('&') if p) if k not in ('page', 'page_size')}
    with notifications_app.test_request_context('/MajdAboulHosn/notifications/search' + query):
        g.current_user = {'id': user_id, 'role': role}
        original = paginate(NotificationService().search(filters))
        service = NotificationService()
        optimized = page_response(*service.page(service.search_filters(filters), page_params))
    assert optimized == original


@pytest.mark.parametrize('query', ['', '?page=3&page_size=17', '?page_size=500'])
def test_notification_user_pages_match_the_original(notifications_app, query):
    from app.services.notifications.service import NotificationService
    with notifications_app.test_request_context('/MajdAboulHosn/notifications/user/2' + query):
        g.current_user = {'id': 2, 'role': 'Security Analyst'}
        original = paginate(NotificationService().by_user(2))
        service = NotificationService()
        optimized = page_response(*service.page(service.user_filters(2), page_params))
    assert optimized == original


def test_shallow_notification_serialization_equals_asdict():
    from dataclasses import asdict
    from app.services.notifications.models import Notification
    item = Notification(id=1, user_id=2, title='t', message='m', notification_type='Threat Alert', severity='High',
                        status='Read', created_at='2026-01-01T00:00:00.000000Z', read_at='2026-01-02T00:00:00.000000Z')
    assert item.to_dict() == asdict(item) and list(item.to_dict()) == list(asdict(item))


def test_playbook_detail_matches_one_query_per_action(tmp_path):
    from app.services.playbooks import create_app
    from app.services.playbooks.service import PlaybookService
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'p.db'), 'AUDIT_ENABLED': False})
    with app.app_context():
        seed_identity_tables(get_db())
    app.test_cli_runner().invoke(args=['init-db', '--backup', str(tmp_path / 'b.db')])
    with sqlite3.connect(tmp_path / 'p.db') as db:
        db.executemany("INSERT INTO playbooks(id,name,description,incident_category,severity,created_by,created_at) "
                       "VALUES(?,?,'d','Malware','High',1,?)", [(1, 'One', stamp(0)), (2, 'Two', stamp(0))])
        db.executemany('INSERT INTO response_actions(id,playbook_id,action_description,step_number,created_at) VALUES(?,?,?,?,?)',
                       [(i, 1 + i % 2, f'Step {i}', 50 - i, stamp(i)) for i in range(1, 41)])
        db.executemany('INSERT INTO response_action_history(action_id,status,completed_at,changed_by,changed_at) '
                       "VALUES(?,'Pending',NULL,1,?)", [(i, stamp(i + k)) for i in range(1, 41) if i % 4 for k in range(i % 3 + 1)])
    with app.test_request_context():
        service = PlaybookService()
        for playbook_id in (1, 2):
            original = dict(service.repo.get(playbook_id))
            original.pop('deleted_at')
            original['actions'] = [service.public_action(row) for row in service.repo.actions(playbook_id)]
            assert service.get(playbook_id) == original
