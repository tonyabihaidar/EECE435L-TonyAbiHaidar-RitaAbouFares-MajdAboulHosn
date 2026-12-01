"""All five real event types, public APIs, ownership, retries and Service 7 reports."""
from contextlib import closing
import json
import secrets
import sqlite3
from threading import Thread
from uuid import uuid4

import pytest
from werkzeug.serving import make_server

from app.services.notifications import create_app as notifications_factory
from app.services.vulnerabilities import create_app as vulnerabilities_factory
from http_system import call, system  # Shared real-HTTP fixture (see http_system.py).


@pytest.mark.parametrize('system',['shared'],indirect=True)
def test_service8_real_events_ownership_and_regressions(system):
    identity,audit,threats,reports,assets,incidents=system['apps']
    key=secrets.token_urlsafe(32); identity_key=secrets.token_urlsafe(32)
    settings={'TESTING':True,'DATABASE':identity.config['DATABASE'],'AUDIT_ENABLED':True,
        'AUDIT_URL':identity.config['AUDIT_URL'],'AUDIT_INGEST_TOKEN':system['secret'],
        'IDENTITY_URL':identity.config['IDENTITY_URL'],'NOTIFICATION_INGEST_TOKEN':key,
        'NOTIFICATION_IDENTITY_TOKEN':identity_key,
        'NOTIFICATION_IDENTITY_URL':system['identity']+'/MajdAboulHosn/internal','HTTP_TIMEOUT':1}
    notifications=notifications_factory(settings|{'AUDIT_OUTBOX':str(system['folder']/'n-audit.db')})
    vulnerabilities=vulnerabilities_factory(settings|{'AUDIT_OUTBOX':str(system['folder']/'v-audit.db'),
        'SERVICE_URLS':{'assets':system['assets']+'/TonyAbiHaidar/assets'}})
    servers=[]; threads=[]
    for app in (notifications,vulnerabilities):
        result=app.test_cli_runner().invoke(args=['init-db'])
        assert result.exit_code==0,result.output
        server=make_server('127.0.0.1',0,app,threaded=True)
        servers.append(server)
        thread=Thread(target=server.serve_forever,daemon=True);thread.start();threads.append(thread)
    nbase=f'http://127.0.0.1:{servers[0].server_port}'
    vbase=f'http://127.0.0.1:{servers[1].server_port}'
    path='/MajdAboulHosn/notifications'
    event_url=nbase+'/MajdAboulHosn/internal/notification-events'
    for index,app in enumerate((identity,incidents,threats,vulnerabilities)):
        app.config.update(NOTIFICATIONS_ENABLED=True,NOTIFICATION_EVENTS_URL=event_url,
            NOTIFICATION_INGEST_TOKEN=key,NOTIFICATION_IDENTITY_TOKEN=identity_key,
            NOTIFICATION_OUTBOX=str(system['folder']/f'producer-{index}.db'))
    admin=system['tokens']['Administrator']; analyst=system['tokens']['Security Analyst']
    auditor=system['tokens']['Auditor']; regular=system['tokens']['Regular User']
    analyst_id=system['ids']['Security Analyst'];regular_id=system['ids']['Regular User']
    try:
        # Dedicated internal endpoints never accept a public bearer as service authority.
        assert call(system['identity'],'/MajdAboulHosn/internal/users/'+str(analyst_id),admin)[0]==401
        assert call(nbase,'/MajdAboulHosn/internal/notification-events',admin,{},'POST')[0]==401
        assert call(system['identity'],'/RitaAbouFares/identity/users/'+str(analyst_id),analyst)[0]==403
        password=secrets.token_urlsafe(20);username='notification_'+uuid4().hex[:12]
        status,user=call(system['identity'],'/TonyAbiHaidar/users/register',admin,
            dict(full_name='Notification test',username=username,email=username+'@example.test',password=password,
                 department='Lab',role='Regular User'),'POST')
        assert status==201
        status,login=call(system['identity'],'/TonyAbiHaidar/users/login',body=dict(identifier=username,password=password),method='POST')
        assert status==200
        user_token=login['access_token']
        status,history=call(nbase,path+'/user/'+str(user['id']),user_token)
        assert status==200 and history['items'][0]['notification_type']=='System Notification'
        # Manual creation, privacy and read tracking.
        status,manual=call(nbase,path,admin,dict(user_id=regular_id,title='Private lab notice',message='For recipient only',
            notification_type='System Notification',severity='Low'),'POST')
        assert status==201
        detail=path+'/'+str(manual['id'])
        assert call(nbase,detail,regular)[0]==200
        assert call(nbase,detail,user_token)[0]==404
        assert call(nbase,detail+'/read',user_token,method='PUT')[0]==404
        assert call(nbase,path+'/user/'+str(regular_id),user_token)[0]==403
        assert call(nbase,detail+'/read',auditor,method='PUT')[0]==403
        status,read=call(nbase,detail+'/read',regular,method='PUT')
        assert status==200 and read['read_at'] and read['status']=='Read'
        assert call(nbase,detail+'/read',regular,method='PUT')[1]['read_at']==read['read_at']
        assert call(nbase,path+'/search',regular)[0]==403
        assert call(nbase,path+'/search?user_id='+str(regular_id),analyst)[0]==403
        # Existing source operations create the remaining four types.
        status,asset=call(system['assets'],'/TonyAbiHaidar/assets',admin,dict(name='Notification lab asset',asset_type='Server',
            ip_address='192.0.2.80',department='Lab',owner_id=system['ids']['Administrator'],criticality='High'),'POST')
        assert status==201
        status,incident=call(system['incidents'],'/TonyAbiHaidar/incidents',admin,dict(title='Critical lab incident',description='HTTP test',
            category='Malware',severity='Critical',asset_id=asset['id']),'POST')
        assert status==201
        assignment='/TonyAbiHaidar/incidents/'+str(incident['id'])+'/assign'
        assert call(system['incidents'],assignment,admin,{'analyst_id':analyst_id},'PUT')[0]==200
        threat_body=dict(threat_type='Domain',threat_value=uuid4().hex+'.example',description='Lab indicator',severity='High',source='HTTP test')
        status,threat=call(system['threats'],'/RitaAbouFares/threats',admin,threat_body,'POST')
        assert status==201
        tpath='/RitaAbouFares/threats/'+str(threat['id'])
        assert call(system['threats'],tpath,admin,{'severity':'Critical'},'PUT')[0]==200
        vpath='/MajdAboulHosn/vulnerabilities'
        status,vuln=call(vbase,vpath,admin,dict(title='Critical lab vulnerability',description='HTTP test',cve_id='CVE-2021-44228',
            cvss_score=10,severity='Critical',asset_id=asset['id'],discovery_source='HTTP test'),'POST')
        assert status==201
        status,all_rows=call(nbase,path+'/search',auditor)
        assert status==200
        assert {'Incident Assignment','Security Alert','System Notification','Threat Alert','Vulnerability Alert'} <= {r['notification_type'] for r in all_rows['items']}
        status,own=call(nbase,path+'/search',analyst)
        assert status==200 and all(r['user_id']==analyst_id for r in own['items'])
        before=len(all_rows['items'])
        assert call(system['threats'],tpath,admin,{'description':'Ordinary edit'},'PUT')[0]==200
        assert call(vbase,vpath+'/'+str(vuln['id']),analyst,{'description':'Ordinary edit'},'PUT')[0]==200
        assert call(nbase,path+'/search',admin)[1]['pagination']['total']==before
        # Service 7 lifecycle and actual report remain operational with notifications enabled.
        for state in ('Under Investigation','In Progress','Resolved','Closed'):
            assert call(vbase,vpath+'/'+str(vuln['id']),analyst,{'status':state},'PUT')[0]==200
        reports.config['SERVICE_URLS']['vulnerabilities']=vbase+vpath+'?page_size=1'
        status,report=call(system['reports'],'/RitaAbouFares/reports/vulnerabilities',auditor)
        assert status==200 and report['total_vulnerabilities']==1 and report['vulnerabilities_by_status']['Closed']==1
        # Notification outage never fails the successful assignment. Replay only once.
        incidents.config['NOTIFICATION_EVENTS_URL']='http://127.0.0.1:1/unavailable'
        assert call(system['incidents'],assignment,admin,{'analyst_id':analyst_id},'PUT')[0]==200
        with closing(sqlite3.connect(incidents.config['NOTIFICATION_OUTBOX'])) as db:
            queued=db.execute('SELECT payload FROM notification_outbox').fetchall()
        assert len(queued)==1
        event=json.loads(queued[0][0])
        incidents.config['NOTIFICATION_EVENTS_URL']=event_url
        assert incidents.test_cli_runner().invoke(args=['flush-notifications']).exit_code==0
        assert call(nbase,'/MajdAboulHosn/internal/notification-events',body=event,method='POST',headers={'X-Service-Token':key})[0]==200
        with closing(sqlite3.connect(identity.config['DATABASE'])) as db:
            assert db.execute('SELECT COUNT(*) FROM notifications WHERE event_id=?',(event['event_id'],)).fetchone()[0]==1
            assert db.execute('PRAGMA foreign_key_check').fetchall()==[]
        assert call(nbase,detail,analyst,method='DELETE')[0]==403
        assert call(nbase,detail,admin,method='DELETE')[0]==200
        assert call(nbase,detail,admin)[0]==404
        status,logs=call(system['audit'],'/RitaAbouFares/logs/search?related_service=notifications',admin)
        assert status==200
        assert {'NOTIFICATION_CREATED','NOTIFICATION_READ','NOTIFICATION_DELETED','NOTIFICATION_EVENT_CREATED','ACCESS_DENIED'} <= {r['action'] for r in logs['items']}
    finally:
        for app in (identity,incidents,threats,vulnerabilities):
            app.config['NOTIFICATIONS_ENABLED']=False
        for server in servers:
            server.shutdown();server.server_close()
        for thread in threads:
            thread.join(timeout=5)
