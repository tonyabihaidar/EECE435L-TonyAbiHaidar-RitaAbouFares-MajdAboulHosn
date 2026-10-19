"""Service 7 with real identity, assets, audit and reports over loopback HTTP."""
from collections import Counter
from contextlib import closing
import sqlite3
from threading import Thread

import pytest
from werkzeug.serving import make_server

from app.services.vulnerabilities import create_app
from test_http_integration import call, system  # Reuse teammate's isolated system fixture.


@pytest.mark.parametrize('system', ['shared'], indirect=True)
def test_service7_real_http_lifecycle_roles_reports_audit_and_outage(system):
    identity_app, _, _, reports, _, _ = system['apps']
    app = create_app({'TESTING': True, 'DATABASE': identity_app.config['DATABASE'],
        'IDENTITY_URL': identity_app.config['IDENTITY_URL'], 'AUDIT_URL': identity_app.config['AUDIT_URL'],
        'AUDIT_INGEST_TOKEN':system['secret'], 'AUDIT_ENABLED':True,
        'AUDIT_OUTBOX':str(system['folder']/'vulnerabilities-outbox.db'),
        'SERVICE_URLS':{'assets':system['assets']+'/TonyAbiHaidar/assets'}, 'HTTP_TIMEOUT':1})
    result = app.test_cli_runner().invoke(args=['init-db'])
    assert result.exit_code == 0, result.output
    server = make_server('127.0.0.1', 0, app, threaded=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f'http://127.0.0.1:{server.server_port}'
    path = '/MajdAboulHosn/vulnerabilities'
    saved = reports.config['SERVICE_URLS']['vulnerabilities']
    reports.config['SERVICE_URLS']['vulnerabilities'] = base+path+'?page_size=1'
    admin = system['tokens']['Administrator']
    analyst = system['tokens']['Security Analyst']
    auditor = system['tokens']['Auditor']
    regular = system['tokens']['Regular User']
    try:
        status, asset = call(system['assets'], '/TonyAbiHaidar/assets', admin,
            {'name':'Service 7 integration asset','asset_type':'Server','ip_address':'192.0.2.70',
             'department':'Lab','owner_id':system['ids']['Administrator'],'criticality':'High'}, 'POST')
        assert status == 201
        body = {'title':'Service 7 integration fixture','description':'Not a real scan finding',
                'cve_id':'CVE-2021-44228','cvss_score':10,'severity':'Critical',
                'asset_id':asset['id'],'discovery_source':'Isolated HTTP test'}
        ids = []
        for severity in ('Critical','High','Low'):
            status, created = call(base, path, admin, body | {'severity':severity}, 'POST')
            assert status == 201
            ids.append(created['id'])
        detail = path+'/'+str(ids[0])
        for token in (admin, analyst, auditor):
            assert call(base, path, token)[0] == 200
            assert call(base, detail, token)[0] == 200
            assert call(base, path+'/search?severity=Critical', token)[1]['pagination']['total'] == 1
        assert call(base, path, regular)[0] == 403
        assert call(base, path)[0] == 401
        assert call(base, path, 'invalid')[0] == 401
        assert call(base, path, analyst, body, 'POST')[0] == 403
        assert call(base, detail, auditor, {'description':'Denied'}, 'PUT')[0] == 403
        assert call(base, detail, analyst, method='DELETE')[0] == 403
        assert call(base, detail, analyst, {'status':'Closed'}, 'PUT')[0] == 400
        resolved = None
        for state in ('Under Investigation','In Progress','Resolved','Closed'):
            status, updated = call(base, detail, analyst, {'status':state}, 'PUT')
            assert status == 200 and updated['status'] == state
            if state == 'Resolved':
                resolved = updated['resolved_at']
            if state == 'Closed':
                assert updated['resolved_at'] == resolved
        for token in (admin, auditor):
            status, report = call(system['reports'], '/RitaAbouFares/reports/vulnerabilities', token)
            assert status == 200
            with closing(sqlite3.connect(app.config['DATABASE'])) as db:
                rows = db.execute('SELECT id,severity,status FROM vulnerabilities').fetchall()
            assert report['total_vulnerabilities'] == len(rows) == 3
            assert report['vulnerabilities_by_severity'] == {s:Counter(r[1] for r in rows)[s] for s in ('Low','Medium','High','Critical')}
            assert report['vulnerabilities_by_status'] == {s:Counter(r[2] for r in rows)[s] for s in ('Open','Under Investigation','In Progress','Resolved','Closed')}
            assert [r['id'] for r in report['critical_vulnerabilities']] == [ids[0]]
            assert report['critical_vulnerability_count'] == 1
        assert call(system['assets'], '/TonyAbiHaidar/assets/'+str(asset['id']), admin, method='DELETE')[0] == 409
        # Upstream outage never invents successful creation or a zero report.
        saved_assets = app.config['SERVICE_URLS']['assets']
        app.config['SERVICE_URLS']['assets'] = ''
        assert call(base, path, admin, body, 'POST')[0] == 503
        app.config['SERVICE_URLS']['assets'] = saved_assets
        saved_audit = app.config['AUDIT_URL']
        app.config['AUDIT_URL'] = 'http://127.0.0.1:1/unavailable'
        assert call(base, detail, analyst, {'description':'Outage recovery test'}, 'PUT')[0] == 200
        with closing(sqlite3.connect(app.config['AUDIT_OUTBOX'])) as db:
            assert db.execute('SELECT COUNT(*) FROM pending_events').fetchone()[0] == 1
        app.config['AUDIT_URL'] = saved_audit
        assert app.test_cli_runner().invoke(args=['flush-audit']).exit_code == 0
        assert call(base, detail, admin, method='DELETE')[0] == 200
        assert call(base, detail, admin)[0] == 404
        status, events = call(system['audit'], '/RitaAbouFares/logs/search?related_service=vulnerabilities', admin)
        assert status == 200
        assert {'VULNERABILITY_CREATED','VULNERABILITY_UPDATED','VULNERABILITY_DELETED','ACCESS_DENIED'} <= {r['action'] for r in events['items']}
        with closing(sqlite3.connect(app.config['DATABASE'])) as db:
            assert db.execute('PRAGMA foreign_key_check').fetchall() == []
            assert db.execute('SELECT COUNT(*) FROM vulnerabilities').fetchone()[0] == 2
        reports.config['SERVICE_URLS']['vulnerabilities'] = ''
        assert call(system['reports'], '/RitaAbouFares/reports/vulnerabilities', admin)[0] == 503
    finally:
        reports.config['SERVICE_URLS']['vulnerabilities'] = saved
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
