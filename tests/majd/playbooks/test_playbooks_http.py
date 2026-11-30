"""Real identity/audit integration and preservation of Service 7/8 records."""
from contextlib import closing
import secrets
import sqlite3
from threading import Thread

import pytest
from werkzeug.serving import make_server

from app.services.playbooks import create_app as playbooks_factory
from app.services.notifications import create_app as notifications_factory
from app.services.vulnerabilities import create_app as vulnerabilities_factory
from http_system import call, system  # Shared real-HTTP fixture (see http_system.py).


@pytest.mark.parametrize('system',['shared'],indirect=True)
def test_playbooks_real_http_identity_audit_retention_and_services7_8(system):
    identity,_,_,reports,_,_=system['apps']
    identity_key=secrets.token_urlsafe(32)
    identity.config['NOTIFICATION_IDENTITY_TOKEN']=identity_key
    common={'TESTING':True,'DATABASE':identity.config['DATABASE'],'AUDIT_ENABLED':True,
        'IDENTITY_URL':identity.config['IDENTITY_URL'],'AUDIT_URL':identity.config['AUDIT_URL'],
        'AUDIT_INGEST_TOKEN':system['secret'],'NOTIFICATION_IDENTITY_TOKEN':identity_key,
        'NOTIFICATION_IDENTITY_URL':system['identity']+'/MajdAboulHosn/internal','HTTP_TIMEOUT':1}
    playbooks=playbooks_factory(common|{'AUDIT_OUTBOX':str(system['folder']/'p-audit.db')})
    notifications=notifications_factory(common|{'AUDIT_OUTBOX':str(system['folder']/'n-audit.db')})
    vulnerabilities=vulnerabilities_factory(common|{'AUDIT_OUTBOX':str(system['folder']/'v-audit.db'),
        'SERVICE_URLS':{'assets':system['assets']+'/TonyAbiHaidar/assets'}})
    servers=[];threads=[]
    for app in (playbooks,notifications,vulnerabilities):
        args=['init-db']+(['--backup',str(system['folder']/'before-playbooks.db')] if app is playbooks else [])
        result=app.test_cli_runner().invoke(args=args)
        assert result.exit_code==0,result.output
        server=make_server('127.0.0.1',0,app,threaded=True)
        servers.append(server)
        thread=Thread(target=server.serve_forever,daemon=True);thread.start();threads.append(thread)
    pbase,nbase,vbase=[f'http://127.0.0.1:{s.server_port}' for s in servers]
    admin=system['tokens']['Administrator'];analyst=system['tokens']['Security Analyst']
    auditor=system['tokens']['Auditor'];regular=system['tokens']['Regular User']
    analyst_id=system['ids']['Security Analyst'];p='/MajdAboulHosn/playbooks'
    try:
        # Set up real Service 7 and 8 data through their APIs, never through cross-service SQL.
        status,asset=call(system['assets'],'/TonyAbiHaidar/assets',admin,dict(name='Playbook integration lab',asset_type='Server',
            ip_address='192.0.2.90',department='Lab',owner_id=system['ids']['Administrator'],criticality='High'),'POST')
        assert status==201
        vpath='/MajdAboulHosn/vulnerabilities'
        status,vuln=call(vbase,vpath,admin,dict(title='Retained vulnerability',description='Integration test',
            cve_id='CVE-2021-44228',cvss_score=5,severity='Medium',asset_id=asset['id'],discovery_source='HTTP test'),'POST')
        assert status==201
        npath='/MajdAboulHosn/notifications'
        status,notice=call(nbase,npath,admin,dict(user_id=analyst_id,title='Retained notification',message='Existing data',
            notification_type='System Notification',severity='Low'),'POST')
        assert status==201
        with closing(sqlite3.connect(common['DATABASE'])) as db:
            # Store protected existing business rows, excluding logs/sessions legitimately written by APIs.
            baseline={t:db.execute('SELECT * FROM '+t+' ORDER BY id').fetchall()
                      for t in ('users','assets','incidents','threats','vulnerabilities','notifications')}
        body=dict(name='Lab playbook',description='Incident response procedure',incident_category='Malware',severity='High')
        status,book=call(pbase,p,admin,body,'POST')
        assert status==201 and book['created_by']==system['ids']['Administrator']
        detail=p+'/'+str(book['id'])
        assert call(pbase,p,analyst,body,'POST')[0]==403
        assert call(pbase,p,regular)[0]==403
        assert call(pbase,p)[0]==401
        assert call(pbase,p,'invalid')[0]==401
        status,second=call(pbase,detail+'/actions',analyst,dict(action_description='Second step',step_number=2),'POST')
        assert status==201
        status,first=call(pbase,detail+'/actions',analyst,dict(action_description='First step',step_number=1,assigned_user_id=analyst_id),'POST')
        assert status==201 and first['assigned_user_id']==analyst_id
        assert call(pbase,detail+'/actions',auditor,dict(action_description='Denied',step_number=3),'POST')[0]==403
        assert call(pbase,detail+'/actions',admin,dict(action_description='Duplicate',step_number=1),'POST')[0]==409
        action_path='/MajdAboulHosn/actions/'+str(first['id'])+'/status'
        assert call(pbase,action_path,analyst,{'status':'Completed'},'PUT')[0]==400
        assert call(pbase,action_path,auditor,{'status':'In Progress'},'PUT')[0]==403
        for state in ('In Progress','Completed'):
            status,updated=call(pbase,action_path,analyst,{'status':state},'PUT')
            assert status==200 and updated['status']==state
        assert updated['completed_at'] and len(updated['history'])==3
        status,detail_record=call(pbase,detail,auditor)
        assert status==200 and [a['step_number'] for a in detail_record['actions']]==[1,2]
        assert call(pbase,p,auditor)[1]['pagination']['total']==1
        # Service 9 uses the restricted service lookup, without granting Analysts user profiles.
        assert call(system['identity'],'/RitaAbouFares/identity/users/'+str(analyst_id),analyst)[0]==403
        assert call(pbase,detail,analyst,method='DELETE')[0]==403
        # Demonstrate preserved business outcome during audit outage and actual delivery recovery.
        saved_audit=playbooks.config['AUDIT_URL']
        playbooks.config['AUDIT_URL']='http://127.0.0.1:1/unavailable'
        assert call(pbase,detail,admin,method='DELETE')[0]==200
        playbooks.config['AUDIT_URL']=saved_audit
        assert playbooks.test_cli_runner().invoke(args=['flush-audit']).exit_code==0
        assert call(pbase,detail,admin)[0]==404
        assert call(pbase,action_path,analyst,{'assigned_user_id':None},'PUT')[0]==404
        status,logs=call(system['audit'],'/RitaAbouFares/logs/search?related_service=playbooks',admin)
        assert status==200
        assert {'PLAYBOOK_CREATED','PLAYBOOK_ACTION_ADDED','PLAYBOOK_ACTION_UPDATED','PLAYBOOK_DELETED','ACCESS_DENIED'} <= {r['action'] for r in logs['items']}
        with closing(sqlite3.connect(common['DATABASE'])) as db:
            assert db.execute('SELECT deleted_at FROM playbooks WHERE id=?',(book['id'],)).fetchone()[0]
            assert db.execute('SELECT COUNT(*) FROM response_action_history WHERE action_id=?',(first['id'],)).fetchone()[0]==3
            assert db.execute('PRAGMA foreign_key_check').fetchall()==[]
            for table,rows in baseline.items():
                assert db.execute('SELECT * FROM '+table+' ORDER BY id').fetchall()==rows
        assert call(nbase,npath+'/'+str(notice['id']),analyst)[1]==notice
        assert call(nbase,npath+'/'+str(notice['id'])+'/read',analyst,method='PUT')[1]['status']=='Read'
        assert call(vbase,vpath+'/'+str(vuln['id']),auditor)[1]==vuln
        assert call(vbase,vpath+'/'+str(vuln['id']),analyst,{'status':'Under Investigation'},'PUT')[0]==200
        reports.config['SERVICE_URLS']['vulnerabilities']=vbase+vpath
        status,report=call(system['reports'],'/RitaAbouFares/reports/vulnerabilities',auditor)
        assert status==200 and report['total_vulnerabilities']==1 and report['vulnerabilities_by_status']['Under Investigation']==1
    finally:
        for server in servers:
            server.shutdown();server.server_close()
        for thread in threads:
            thread.join(timeout=5)
