"""Service 7 API tests: isolated real SQLite, injected identity/asset HTTP boundary."""
from pathlib import Path
from unittest.mock import patch
import sqlite3

import pytest

from majd_testing import SCHEMA

from app.common.errors import ApiError
from app.database.connection import get_db
from app.services.vulnerabilities import create_app
from app.services.vulnerabilities.repository import VulnerabilityRepository

BASE = '/MajdAboulHosn/vulnerabilities'
ROLES = {'admin': 'Administrator', 'analyst': 'Security Analyst', 'auditor': 'Auditor', 'regular': 'Regular User'}


def auth(role='admin'):
    return {'Authorization': 'Bearer ' + role}


def payload(**changes):
    return dict(title='Local lab finding', description='Deliberate test fixture, not a scan result',
                cve_id='CVE-2021-44228', cvss_score=10, severity='Critical',
                asset_id=1, discovery_source='Isolated automated test', **{}) | changes


@pytest.fixture
def setup(tmp_path):
    events = []
    # Keep the mocked dependency independent of local .env endpoints.
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'shared.db'),
        'AUDIT_OUTBOX': str(tmp_path / 'audit-outbox.db'), 'AUDIT_ENABLED': True,
        'AUDIT_SENDER': events.append,
        'SERVICE_URLS': {'assets': 'http://127.0.0.1:5007/TonyAbiHaidar/assets'},
        'IDENTITY_RESOLVER': lambda token: {'id': 1, 'role': ROLES[token]} if token in ROLES else None})
    with app.app_context():
        db = get_db()
        db.executescript(SCHEMA.read_text())
        db.execute("INSERT INTO users(full_name,username,email,password_hash,department,role) VALUES('Test','test','test@example.test','unused','Lab','Administrator')")
        db.execute("INSERT INTO assets(name,asset_type,ip_address,department,owner_id,criticality) VALUES('Lab','Server','192.0.2.1','Lab',1,'High')")
        db.commit()
    assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
    with patch('app.services.vulnerabilities.service.request_json', return_value={'id': 1}) as upstream:
        yield app, app.test_client(), upstream, events


def create(client, **changes):
    response = client.post(BASE, json=payload(**changes), headers=auth())
    assert response.status_code == 201, response.get_json()
    return response.get_json()


@pytest.mark.parametrize('role', list(ROLES))
@pytest.mark.parametrize('operation', ['create','list','detail','update','search','delete'])
def test_every_endpoint_role_matrix(setup, role, operation):
    app, client, upstream, events = setup
    item = create(client)
    path = BASE + '/' + str(item['id'])
    specs = {'create': ('post', BASE, payload(), {'admin'}, 201),
        'list': ('get', BASE, None, {'admin','analyst','auditor'}, 200),
        'detail': ('get', path, None, {'admin','analyst','auditor'}, 200),
        'update': ('put', path, {'description':'Updated'}, {'admin','analyst'}, 200),
        'search': ('get', BASE+'/search?severity=Critical', None, {'admin','analyst','auditor'}, 200),
        'delete': ('delete', path, None, {'admin'}, 200)}
    method, url, body, allowed, status = specs[operation]
    response = getattr(client, method)(url, json=body, headers=auth(role))
    assert response.status_code == (status if role in allowed else 403)
    if role not in allowed:
        assert events[-1]['action'] == 'ACCESS_DENIED'
        assert events[-1]['related_service'] == 'vulnerabilities'


@pytest.mark.parametrize('headers', [{}, auth('bad'), {'Authorization':'Basic bad'}, {'Authorization':'Bearer '}])
@pytest.mark.parametrize('method,path', [('post',''),('get',''),('get','/1'),('put','/1'),('get','/search'),('delete','/1')])
def test_every_endpoint_rejects_missing_invalid_auth(setup, headers, method, path):
    assert getattr(setup[1], method)(BASE+path, headers=headers).status_code == 401


@pytest.mark.parametrize('changes', [ {'cvss_score': v} for v in (-1,11,True,'8',None,[],float('nan'),float('inf'))] +
    [{'cve_id':v} for v in ('','CVE-21-1234','CVE-2021-123','CVE-2021-1234x',None)] +
    [{'severity':v} for v in ('Urgent',[],None)] +
    [{'asset_id':v} for v in (0,-1,True,'1',1<<63)] +
    [{'title':' '},{'description':None},{'discovery_source':''},{'title':'a'*256}, {'status':'Closed'}, {'resolved_at':None}])
def test_create_rejects_invalid_fields_without_writes(setup, changes):
    app, client, upstream, _ = setup
    response = client.post(BASE, json=payload(**changes), headers=auth())
    assert response.status_code == 400, response.get_json()
    assert response.get_json()['status'] == 'error'
    upstream.assert_not_called()
    with app.app_context():
        assert get_db().execute('SELECT COUNT(*) FROM vulnerabilities').fetchone()[0] == 0


@pytest.mark.parametrize('field', sorted(payload()))
def test_each_required_field(setup, field):
    data = payload()
    del data[field]
    assert setup[1].post(BASE, json=data, headers=auth()).status_code == 400


def test_malformed_json_update_immutable_fields_and_ids(setup):
    _, client, _, _ = setup
    for data in ('{broken', '[]', 'null', ''):
        assert client.post(BASE, data=data, content_type='application/json', headers=auth()).status_code == 400
    item = create(client)
    for data in ({}, {'title':'Changed'}, {'asset_id':1}, {'cve_id':'CVE-2020-1234'}, {'created_at':'x'}, {'severity':[]}, {'cvss_score':11}):
        assert client.put(BASE+'/'+str(item['id']), json=data, headers=auth()).status_code == 400
    for method in ('get','put','delete'):
        assert getattr(client, method)(BASE+'/99999', headers=auth()).status_code == 404
        assert getattr(client, method)(BASE+'/0', headers=auth()).status_code == 400
        assert getattr(client, method)(BASE+'/'+str(1<<63), headers=auth()).status_code == 400
    assert client.get(BASE+'/not-an-id', headers=auth()).status_code == 404
    assert client.patch(BASE+'/1', headers=auth()).status_code == 405


@pytest.mark.parametrize('status', [401,403,404,502,503,504])
def test_asset_upstream_errors_remain_explicit(setup, status):
    app, client, upstream, _ = setup
    upstream.side_effect = ApiError(status, 'Asset dependency error')
    assert client.post(BASE, json=payload(), headers=auth()).status_code == status
    with app.app_context():
        assert get_db().execute('SELECT COUNT(*) FROM vulnerabilities').fetchone()[0] == 0


@pytest.mark.parametrize('result', [None, [], {}, {'id':True}, {'id':2}, {'id':'1'}])
def test_malformed_asset_response(setup, result):
    setup[2].return_value = result
    assert setup[1].post(BASE, json=payload(), headers=auth()).status_code == 502


def test_create_persists_normalizes_and_verifies_asset_over_http(setup):
    app, client, upstream, events = setup
    item = create(client, cve_id=' cve-2021-44228 ')
    assert item['cve_id'] == 'CVE-2021-44228'
    assert item['status'] == 'Open' and item['resolved_at'] is None
    assert upstream.call_args.args == ('GET', 'http://127.0.0.1:5007/TonyAbiHaidar/assets/1')
    assert upstream.call_args.kwargs['token'] == 'admin'
    with app.app_context():
        assert dict(get_db().execute('SELECT * FROM vulnerabilities').fetchone()) == item
        with pytest.raises(sqlite3.IntegrityError):
            get_db().execute('DELETE FROM assets WHERE id=1')
        get_db().rollback()
    assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
    assert client.get(BASE+'/1', headers=auth()).get_json() == item
    assert events[-1]['action'] == 'VULNERABILITY_CREATED'


def test_complete_lifecycle_and_resolution_date(setup):
    app, client, _, events = setup
    item = create(client)
    path = BASE+'/'+str(item['id'])
    for target in ('Closed','Resolved','Open'):
        assert client.put(path, json={'status':target}, headers=auth('analyst')).status_code == 400
    for target in ('Under Investigation','In Progress','Resolved','Closed'):
        previous = client.get(path, headers=auth()).get_json()
        response = client.put(path, json={'status':target}, headers=auth('analyst'))
        assert response.status_code == 200
        updated = response.get_json()
        assert updated['status'] == target
        if target == 'Closed':
            assert updated['resolved_at'] == previous['resolved_at']
        elif target == 'Resolved':
            assert updated['resolved_at'] >= updated['created_at']
        else:
            assert updated['resolved_at'] is None
        assert client.put(path, json={'status':target}, headers=auth()).status_code == 400
    assert client.put(path, json={'status':'Open'}, headers=auth()).status_code == 400
    assert client.put(path, json={'description':'Reviewed', 'severity':'High', 'cvss_score':7.5}, headers=auth()).status_code == 200
    assert client.delete(path, headers=auth()).status_code == 200
    assert client.get(path, headers=auth()).status_code == 404
    assert events[-1]['action'] == 'VULNERABILITY_DELETED'


def test_resolution_timestamp_validation(setup):
    _, client, _, _ = setup
    item = create(client)
    path = BASE+'/'+str(item['id'])
    assert client.put(path, json={'resolved_at':item['created_at']}, headers=auth()).status_code == 400
    for state in ('Under Investigation','In Progress'):
        assert client.put(path, json={'status':state}, headers=auth()).status_code == 200
    for stamp in (None, '2026-01-01', '2000-01-01T00:00:00Z', '9999-01-01T00:00:00Z'):
        assert client.put(path, json={'status':'Resolved','resolved_at':stamp}, headers=auth()).status_code == 400
    response = client.put(path, json={'status':'Resolved','resolved_at':item['created_at']}, headers=auth())
    assert response.status_code == 200 and response.get_json()['resolved_at'] == item['created_at']


def test_search_pagination_empty_and_exact_filters(setup):
    _, client, _, _ = setup
    first = create(client)
    create(client, cve_id='CVE-2020-1234', severity='Low')
    create(client, cve_id='CVE-2020-12345', severity='High')
    for query in ({'cve_id':first['cve_id']},{'severity':'Critical'},
                  {'cve_id':first['cve_id'],'severity':'Critical','asset_id':1,'status':'Open'}):
        result = client.get(BASE+'/search', query_string=query, headers=auth('auditor')).get_json()
        assert result['items'] == [first]
    assert len(client.get(BASE+'/search?asset_id=1&status=Open', headers=auth()).get_json()['items']) == 3
    assert client.get(BASE+'/search?status=Closed', headers=auth()).get_json()['items'] == []
    page = client.get(BASE+'?page_size=2', headers=auth()).get_json()
    second = client.get(page['next'], headers=auth()).get_json()
    assert page['pagination']['total'] == 3 and len(second['items']) == 1 and second['next'] is None
    assert len({r['id'] for r in page['items']+second['items']}) == 3


@pytest.mark.parametrize('query', ['bad=x','severity=High&severity=Low','asset_id=0','asset_id=true',
    'asset_id=999999999999999999999','severity=Urgent','status=Mitigated','cve_id=bad',
    'page=0','page_size=501','page_size=bad'])
def test_invalid_search(setup, query):
    assert setup[1].get(BASE+'/search?'+query, headers=auth()).status_code == 400


def test_foreign_key_race_and_missing_configuration(setup):
    app, client, upstream, _ = setup
    upstream.return_value = {'id':2}
    assert client.post(BASE, json=payload(asset_id=2), headers=auth()).status_code == 409
    app.config['SERVICE_URLS']['assets'] = ''
    assert client.post(BASE, json=payload(), headers=auth()).status_code == 503


def test_repository_rejects_stale_update(setup):
    app, client, _, _ = setup
    old = create(client)
    assert client.put(BASE+'/1', json={'description':'Concurrent edit'}, headers=auth()).status_code == 200
    with app.app_context():
        assert VulnerabilityRepository().update(1, {'severity':'Low'}, old) is None
        assert get_db().execute('SELECT description FROM vulnerabilities').fetchone()[0] == 'Concurrent edit'


def test_initialization_requires_assets_and_database_failure_is_json(tmp_path):
    app = create_app({'TESTING':True,'DATABASE':str(tmp_path/'empty.db'),'AUDIT_ENABLED':False,
                      'IDENTITY_RESOLVER':lambda _: {'id':1,'role':'Administrator'}})
    assert app.test_cli_runner().invoke(args=['init-db']).exit_code != 0
    response = app.test_client().get(BASE, headers=auth())
    assert response.status_code == 503 and response.get_json()['status'] == 'error'
