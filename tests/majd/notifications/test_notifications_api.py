"""Service 8 API checks with real temporary SQLite and a stubbed identity boundary."""
from pathlib import Path
import sqlite3
from uuid import uuid4
from unittest.mock import patch

import pytest

from majd_testing import SCHEMA

from app.common.errors import ApiError
from app.common.service_runtime import utcnow
from app.database.connection import get_db
from app.services.notifications import create_app

BASE='/MajdAboulHosn/notifications'
INTERNAL='/MajdAboulHosn/internal/notification-events'
ROLES={'admin':(1,'Administrator'),'analyst':(2,'Security Analyst'),'auditor':(3,'Auditor'),
       'regular':(4,'Regular User'),'other':(5,'Security Analyst')}


def auth(role='admin'):
    return {'Authorization':'Bearer '+role}


def payload(**changes):
    return dict(user_id=2,title='Lab notice',message='Local test notification',
                notification_type='Security Alert',severity='High') | changes


def event(**changes):
    return dict(event_id=str(uuid4()),kind='INCIDENT_ASSIGNED',resource_id=12,
                user_id=2,severity='High',timestamp=utcnow()) | changes


@pytest.fixture
def setup(tmp_path):
    audits=[]
    app=create_app({'TESTING':True,'DATABASE':str(tmp_path/'shared.db'),
        'AUDIT_ENABLED':True,'AUDIT_OUTBOX':str(tmp_path/'audit.db'),'AUDIT_SENDER':audits.append,
        'NOTIFICATION_INGEST_TOKEN':'test-ingest','NOTIFICATION_IDENTITY_TOKEN':'test-identity',
        'IDENTITY_RESOLVER':lambda token: dict(id=ROLES[token][0],role=ROLES[token][1],account_status='Active') if token in ROLES else None})
    with app.app_context():
        db=get_db()
        db.executescript(SCHEMA.read_text())
        for number in range(1,7):
            role=next((r for i,r in ROLES.values() if i==number),'Regular User')
            db.execute('INSERT INTO users(id,full_name,username,email,password_hash,department,role) VALUES(?,?,?,?,?,?,?)',
                (number,'Test',f'test{number}',f'{number}@example.test','unused','Lab',role))
        db.commit()
    assert app.test_cli_runner().invoke(args=['init-db']).exit_code==0
    def lookup(suffix, fallback=None):
        def user(number):
            return dict(id=number,role=next((r for i,r in ROLES.values() if i==number),'Regular User'),account_status='Active')
        if suffix=='/alert-recipients':
            return {'items':[user(1),user(2),user(5)]}
        number=int(suffix.rsplit('/',1)[1])
        if number not in range(1,7):
            raise ApiError(404,'User not found')
        return user(number)
    with patch('app.services.notifications.service.identity_get',side_effect=lookup) as upstream:
        yield app,app.test_client(),upstream,audits


def create(client,**changes):
    response=client.post(BASE,json=payload(**changes),headers=auth())
    assert response.status_code==201,response.get_json()
    return response.get_json()


@pytest.mark.parametrize('role',['admin','analyst','auditor','regular'])
@pytest.mark.parametrize('operation',['create','user','detail','read','search','delete'])
def test_all_six_role_permissions(setup,role,operation):
    _,client,_,_=setup
    user_id=ROLES[role][0]
    row=create(client,user_id=user_id)
    path=BASE+'/'+str(row['id'])
    specs={'create':('post',BASE,payload(),{'admin'},201),
        'user':('get',BASE+'/user/'+str(user_id),None,set(ROLES),200),
        'detail':('get',path,None,set(ROLES),200),
        'read':('put',path+'/read',{}, {'admin','analyst','regular'},200),
        'search':('get',BASE+'/search',None,{'admin','analyst','auditor'},200),
        'delete':('delete',path,None,{'admin'},200)}
    method,url,body,allowed,status=specs[operation]
    response=getattr(client,method)(url,json=body,headers=auth(role))
    assert response.status_code==(status if role in allowed else 403),response.get_json()


@pytest.mark.parametrize('headers',[{},auth('bad'),{'Authorization':'Basic bad'},{'Authorization':'Bearer '}])
@pytest.mark.parametrize('method,path',[('post',''),('get','/user/2'),('get','/1'),('put','/1/read'),('get','/search'),('delete','/1')])
def test_auth_required_on_every_endpoint(setup,headers,method,path):
    assert getattr(setup[1],method)(BASE+path,headers=headers).status_code==401


@pytest.mark.parametrize('role',['analyst','regular'])
def test_ownership_detail_read_list_and_search(setup,role):
    app,client,_,audits=setup
    foreign=create(client,user_id=5)
    own=create(client,user_id=ROLES[role][0])
    path=BASE+'/'+str(foreign['id'])
    assert client.get(path,headers=auth(role)).status_code==404
    assert client.put(path+'/read',headers=auth(role)).status_code==404
    assert client.get(BASE+'/user/5',headers=auth(role)).status_code==403
    if role=='analyst':
        assert client.get(BASE+'/search?user_id=5',headers=auth(role)).status_code==403
        rows=client.get(BASE+'/search',headers=auth(role)).get_json()['items']
        assert [r['id'] for r in rows]==[own['id']]
    assert client.get(path,headers=auth()).get_json()['status']=='Unread'
    assert any(a['action']=='ACCESS_DENIED' and a['related_service']=='notifications' for a in audits)


@pytest.mark.parametrize('changes',[{'user_id':v} for v in (0,-1,True,'2',1<<63)]+
    [{'title':' '},{'message':None},{'title':'x'*256},{'message':'x'*4097},
     {'notification_type':'Unknown'},{'notification_type':[]},{'severity':'Urgent'},
     {'severity':[]},{'status':'Read'},{'read_at':utcnow()},{'created_at':utcnow()},{'event_id':'bad'}])
def test_invalid_creation_has_no_writes(setup,changes):
    app,client,upstream,_=setup
    assert client.post(BASE,json=payload(**changes),headers=auth()).status_code==400
    upstream.assert_not_called()
    with app.app_context():
        assert get_db().execute('SELECT COUNT(*) FROM notifications').fetchone()[0]==0


@pytest.mark.parametrize('field',sorted(payload()))
def test_required_fields(setup,field):
    body=payload(); del body[field]
    assert setup[1].post(BASE,json=body,headers=auth()).status_code==400


@pytest.mark.parametrize('kind',['Incident Assignment','Security Alert','System Notification','Threat Alert','Vulnerability Alert'])
def test_supported_types_persist(setup,kind):
    app,client,_,_=setup
    row=create(client,notification_type=kind)
    assert row['status']=='Unread' and row['read_at'] is None
    with app.app_context():
        stored=get_db().execute('SELECT * FROM notifications WHERE id=?',(row['id'],)).fetchone()
        assert stored['notification_type']==kind and stored['user_id']==2
    assert app.test_cli_runner().invoke(args=['init-db']).exit_code==0
    assert client.get(BASE+'/'+str(row['id']),headers=auth('analyst')).get_json()==row


def test_read_is_idempotent_and_client_cannot_choose_timestamp(setup):
    app,client,_,audits=setup
    row=create(client)
    path=BASE+'/'+str(row['id'])+'/read'
    first=client.put(path,headers=auth('analyst'))
    assert first.status_code==200
    assert first.get_json()['status']=='Read'
    assert first.get_json()['read_at']>=row['created_at']
    assert client.put(path,json={},headers=auth('analyst')).get_json()==first.get_json()
    for body in ('{broken','null','[]','{"read_at":"2030-01-01T00:00:00Z"}','{"status":"Unread"}'):
        assert client.put(path,data=body,content_type='application/json',headers=auth()).status_code==400
    assert sum(a['action']=='NOTIFICATION_READ' for a in audits)==1
    with app.app_context():
        assert get_db().execute('SELECT read_at FROM notifications').fetchone()[0]==first.get_json()['read_at']


def test_search_all_filters_pagination_and_empty_list(setup):
    _,client,_,_=setup
    first=create(client)
    create(client,notification_type='Threat Alert',severity='Critical')
    create(client,user_id=4)
    for query in ('user_id=2&notification_type=Security%20Alert&severity=High&status=Unread',
                  'notification_type=Security%20Alert&user_id=2'):
        assert client.get(BASE+'/search?'+query,headers=auth('auditor')).get_json()['items']==[first]
    page=client.get(BASE+'/user/2?page_size=1',headers=auth('analyst')).get_json()
    assert page['pagination']['total']==2 and len(page['items'])==1
    assert client.get(page['next'],headers=auth('analyst')).get_json()['next'] is None
    assert client.get(BASE+'/user/6',headers=auth()).get_json()['items']==[]
    assert client.get(BASE+'/user/999',headers=auth()).status_code==404
    assert client.get(BASE+'/search?status=Read',headers=auth()).get_json()['items']==[]


@pytest.mark.parametrize('query',['unknown=x','status=Read&status=Unread','user_id=0','user_id=true',
    'user_id=99999999999999999999','notification_type=No','severity=Urgent','status=Open','page=0','page_size=501'])
def test_bad_search_queries(setup,query):
    assert setup[1].get(BASE+'/search?'+query,headers=auth()).status_code==400


def test_deleting_the_recipient_cascades_to_their_notifications(setup):
    app,client,_,_=setup
    row=create(client)
    with app.app_context():
        db=get_db()
        assert db.execute('SELECT COUNT(*) FROM notifications WHERE user_id=2').fetchone()[0]>=1
        db.execute('DELETE FROM users WHERE id=2')
        db.commit()
        assert db.execute('SELECT COUNT(*) FROM notifications WHERE user_id=2').fetchone()[0]==0
    assert row['user_id']==2


def test_missing_records_delete_foreign_key_and_bad_json(setup):
    app,client,_,audits=setup
    row=create(client)
    path=BASE+'/'+str(row['id'])
    assert client.delete(path,headers=auth('analyst')).status_code==403
    assert client.delete(path,headers=auth()).status_code==200
    for method,suffix in [('get',''),('delete',''),('put','/read')]:
        assert getattr(client,method)(path+suffix,headers=auth()).status_code==404
        assert getattr(client,method)(BASE+'/0'+suffix,headers=auth()).status_code==400
    assert audits[-1]['action']=='NOTIFICATION_DELETED'
    assert client.post(BASE,data='{bad',content_type='application/json',headers=auth()).status_code==400


@pytest.mark.parametrize('status',[401,403,404,502,503,504])
def test_identity_failures_preserved(setup,status):
    setup[2].side_effect=ApiError(status,'Unavailable user')
    assert setup[1].post(BASE,json=payload(),headers=auth()).status_code==status


@pytest.mark.parametrize('record',[None,{}, {'id':True}, {'id':3,'role':'Security Analyst','account_status':'Active'},
    {'id':2,'role':'Security Analyst','account_status':'Inactive'}])
def test_invalid_inactive_recipient(setup,record):
    setup[2].side_effect=None; setup[2].return_value=record
    expected=400 if isinstance(record,dict) and record.get('account_status')=='Inactive' else 502
    assert setup[1].post(BASE,json=payload(),headers=auth()).status_code==expected


def test_internal_auth_and_retry_after_deletion(setup):
    app,client,upstream,audits=setup
    data=event()
    for headers in ({},auth(),{'X-Service-Token':'wrong'}):
        assert client.post(INTERNAL,json=data,headers=headers).status_code==401
    headers={'X-Service-Token':'test-ingest'}
    first=client.post(INTERNAL,json=data,headers=headers)
    assert first.status_code==201 and first.get_json()['recipient_count']==1
    row=client.get(BASE+'/user/2',headers=auth()).get_json()['items'][0]
    assert row['notification_type']=='Incident Assignment'
    assert client.delete(BASE+'/'+str(row['id']),headers=auth()).status_code==200
    upstream.reset_mock()
    repeat=client.post(INTERNAL,json=data,headers=headers)
    assert repeat.status_code==200 and repeat.get_json()==first.get_json()
    upstream.assert_not_called()
    assert client.post(INTERNAL,json=data|{'resource_id':13},headers=headers).status_code==409
    with app.app_context():
        assert get_db().execute('SELECT COUNT(*) FROM notifications').fetchone()[0]==0
        assert get_db().execute('SELECT COUNT(*) FROM notification_events').fetchone()[0]==1
    app.config['NOTIFICATION_INGEST_TOKEN']=''
    assert client.post(INTERNAL,json=data,headers=headers).status_code==503


@pytest.mark.parametrize('kind,label',[('CRITICAL_INCIDENT','Security Alert'),('CRITICAL_THREAT','Threat Alert'),
                                     ('CRITICAL_VULNERABILITY','Vulnerability Alert'),('USER_CREATED','System Notification')])
def test_event_rules(setup,kind,label):
    _,client,_,_=setup
    data=event(kind=kind,severity='Critical',user_id=None)
    if kind=='USER_CREATED':
        data.update(resource_id=4,user_id=4,severity='Low')
    response=client.post(INTERNAL,json=data,headers={'X-Service-Token':'test-ingest'})
    assert response.status_code==201,response.get_json()
    assert response.get_json()['recipient_count']==(1 if kind=='USER_CREATED' else 3)
    rows=client.get(BASE+'/search',headers=auth()).get_json()['items']
    assert all(row['notification_type']==label for row in rows)


@pytest.mark.parametrize('changes',[{'event_id':'bad'},{'kind':'FAKE'},{'resource_id':True},
    {'timestamp':'9999-01-01T00:00:00Z'},{'timestamp':'2026-01-01'},{'user_id':None},
    {'kind':'CRITICAL_THREAT','user_id':None,'severity':'Low'},
    {'kind':'USER_CREATED','user_id':2,'resource_id':3,'severity':'Low'}, {'message':'untrusted'}])
def test_invalid_internal_events(setup,changes):
    assert setup[1].post(INTERNAL,json=event(**changes),headers={'X-Service-Token':'test-ingest'}).status_code==400


def test_uninitialized_database(tmp_path):
    app=create_app({'TESTING':True,'DATABASE':str(tmp_path/'empty.db'),'AUDIT_ENABLED':False,
        'IDENTITY_RESOLVER':lambda _:dict(id=1,role='Administrator')})
    assert app.test_cli_runner().invoke(args=['init-db']).exit_code!=0
    assert app.test_client().get(BASE+'/search',headers=auth()).status_code==503


def test_deleting_a_user_removes_their_notifications_and_legacy_tables_are_upgraded(tmp_path):
    """notifications.user_id is ON DELETE CASCADE; init-db rebuilds an older RESTRICT table keeping rows."""
    database = tmp_path / 'shared.db'
    app = create_app({'TESTING': True, 'DATABASE': str(database), 'AUDIT_OUTBOX': str(tmp_path / 'o.db')})
    with sqlite3.connect(database) as db:
        db.execute('CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT)')
        db.execute("INSERT INTO users(username) VALUES ('a'), ('b')")
        db.executescript("""
            CREATE TABLE notification_events (event_id TEXT PRIMARY KEY, payload TEXT NOT NULL,
                recipient_count INTEGER NOT NULL, received_at TEXT NOT NULL);
            CREATE TABLE notifications (id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
                title TEXT NOT NULL, message TEXT NOT NULL, notification_type TEXT NOT NULL, severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Unread', created_at TEXT NOT NULL, read_at TEXT,
                event_id TEXT REFERENCES notification_events(event_id) ON DELETE RESTRICT, UNIQUE(event_id,user_id));
            INSERT INTO notifications(user_id,title,message,notification_type,severity,created_at)
                VALUES (1,'t','m','Security Alert','High','2026-01-01T00:00:00.000000Z'),
                       (2,'t','m','Security Alert','High','2026-01-01T00:00:00.000000Z');
        """)
    assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
    with sqlite3.connect(database) as db:
        db.execute('PRAGMA foreign_keys = ON')
        assert [row[6] for row in db.execute('PRAGMA foreign_key_list(notifications)') if row[3] == 'user_id'] == ['CASCADE']
        assert db.execute('SELECT COUNT(*) FROM notifications').fetchone()[0] == 2
        db.execute('DELETE FROM users WHERE id = 1')
        assert db.execute('SELECT user_id FROM notifications').fetchall() == [(2,)]
    assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
