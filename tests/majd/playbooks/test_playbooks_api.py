"""Service 9 HTTP contract using real temporary SQLite and stubbed identity HTTP."""
from pathlib import Path
import sqlite3
from unittest.mock import patch

import pytest

from majd_testing import SCHEMA

from app.common.errors import ApiError
from app.database.connection import get_db
from app.services.playbooks import create_app
from app.services.playbooks.repository import PlaybookRepository

BASE='/MajdAboulHosn/playbooks'
ACTION='/MajdAboulHosn/actions'
ROLES={'admin':(1,'Administrator'),'analyst':(2,'Security Analyst'),'auditor':(3,'Auditor'),'regular':(4,'Regular User')}


def auth(role='admin'):
    return {'Authorization':'Bearer '+role}


def payload(**changes):
    return dict(name='Lab response',description='Lab procedure',incident_category='Phishing',severity='High') | changes


@pytest.fixture
def setup(tmp_path):
    audits=[]
    app=create_app({'TESTING':True,'DATABASE':str(tmp_path/'shared.db'),'AUDIT_ENABLED':True,
        'AUDIT_OUTBOX':str(tmp_path/'audit.db'),'AUDIT_SENDER':audits.append,
        'NOTIFICATION_IDENTITY_TOKEN':'test-identity-key',
        'IDENTITY_RESOLVER':lambda token: dict(id=ROLES[token][0],role=ROLES[token][1],account_status='Active') if token in ROLES else None})
    with app.app_context():
        db=get_db()
        db.executescript(SCHEMA.read_text())
        for name,(number,role) in ROLES.items():
            db.execute('INSERT INTO users(id,full_name,username,email,password_hash,department,role) VALUES(?,?,?,?,?,?,?)',
                (number,'Test',name,name+'@example.test','unused','Lab',role))
        db.commit()
    result=app.test_cli_runner().invoke(args=['init-db','--backup',str(tmp_path/'before.db')])
    assert result.exit_code==0,result.output
    with patch('app.services.playbooks.service.request_json',return_value={'id':2,'role':'Security Analyst','account_status':'Active'}) as upstream:
        yield app,app.test_client(),upstream,audits


def create(client,**changes):
    response=client.post(BASE,json=payload(**changes),headers=auth())
    assert response.status_code==201,response.get_json()
    return response.get_json()


def add(client,playbook_id,**changes):
    body=dict(action_description='Review the incident evidence',step_number=1) | changes
    response=client.post(f'{BASE}/{playbook_id}/actions',json=body,headers=auth('analyst'))
    assert response.status_code==201,response.get_json()
    return response.get_json()


@pytest.mark.parametrize('role',ROLES)
@pytest.mark.parametrize('operation',['create','list','get','add','update','delete'])
def test_all_endpoint_roles(setup,role,operation):
    _,client,_,_=setup
    p=create(client);a=add(client,p['id'])
    specs={'create':('post',BASE,payload(),{'admin'},201),
        'list':('get',BASE,None,{'admin','analyst','auditor'},200),
        'get':('get',f"{BASE}/{p['id']}",None,{'admin','analyst','auditor'},200),
        'add':('post',f"{BASE}/{p['id']}/actions",dict(action_description='Second',step_number=2),{'admin','analyst'},201),
        'update':('put',f"{ACTION}/{a['id']}/status",{'status':'In Progress'},{'admin','analyst'},200),
        'delete':('delete',f"{BASE}/{p['id']}",None,{'admin'},200)}
    method,path,body,allowed,status=specs[operation]
    response=getattr(client,method)(path,json=body,headers=auth(role))
    assert response.status_code==(status if role in allowed else 403),response.get_json()


@pytest.mark.parametrize('headers',[{},auth('invalid'),{'Authorization':'Basic x'},{'Authorization':'Bearer '}])
@pytest.mark.parametrize('method,path',[('post',BASE),('get',BASE),('get',BASE+'/1'),('post',BASE+'/1/actions'),
    ('put',ACTION+'/1/status'),('delete',BASE+'/1')])
def test_every_endpoint_requires_auth(setup,headers,method,path):
    assert getattr(setup[1],method)(path,headers=headers).status_code==401


@pytest.mark.parametrize('changes',[{'name':''},{'name':'x'*256},{'description':None},{'description':'x'*4097},
    {'incident_category':' '},{'incident_category':'x'*101},{'severity':'Urgent'},{'severity':[]},
    {'id':1},{'created_by':2},{'created_at':'now'},{'status':'Active'}])
def test_bad_creation(setup,changes):
    assert setup[1].post(BASE,json=payload(**changes),headers=auth()).status_code==400


@pytest.mark.parametrize('field',sorted(payload()))
def test_required_fields(setup,field):
    data=payload();del data[field]
    assert setup[1].post(BASE,json=data,headers=auth()).status_code==400


def test_create_list_pagination_and_persistence(setup):
    app,client,_,_=setup
    assert client.get(BASE,headers=auth()).get_json()['items']==[]
    first=create(client)
    create(client,name='Second')
    assert first['created_by']==1 and first['actions']==[] and first['created_at'].endswith('Z')
    page=client.get(BASE+'?page_size=1',headers=auth('auditor')).get_json()
    second=client.get(page['next'],headers=auth('auditor')).get_json()
    assert page['pagination']['total']==2 and second['next'] is None
    assert len({r['id'] for r in page['items']+second['items']})==2
    with app.app_context():
        assert get_db().execute('SELECT COUNT(*) FROM playbooks').fetchone()[0]==2
        assert get_db().execute('SELECT created_by FROM playbooks WHERE id=?',(first['id'],)).fetchone()[0]==1


@pytest.mark.parametrize('query',['unknown=x','page=0','page_size=501','page_size=bad','page=1&page=2'])
def test_bad_list_parameters(setup,query):
    assert setup[1].get(BASE+'?'+query,headers=auth()).status_code==400


@pytest.mark.parametrize('changes',[{'step_number':v} for v in (0,-1,True,'1',1.5,1<<63)]+
    [{'action_description':''},{'action_description':'x'*4097},{'status':'Completed'}, {'completed_at':'now'},{'assigned_user_id':True}])
def test_invalid_actions(setup,changes):
    _,client,_,_=setup
    p=create(client)
    body=dict(action_description='Review',step_number=1)|changes
    assert client.post(f"{BASE}/{p['id']}/actions",json=body,headers=auth()).status_code==400
    assert client.get(f"{BASE}/{p['id']}",headers=auth()).get_json()['actions']==[]


def test_order_duplicates_and_same_step_in_different_playbooks(setup):
    _,client,_,_=setup
    p=create(client);other=create(client)
    add(client,p['id'],step_number=20)
    add(client,p['id'],step_number=5)
    add(client,other['id'],step_number=5)
    detail=client.get(f"{BASE}/{p['id']}",headers=auth()).get_json()
    assert [a['step_number'] for a in detail['actions']]==[5,20]
    assert client.post(f"{BASE}/{p['id']}/actions",json={'action_description':'Duplicate','step_number':5},headers=auth()).status_code==409


def test_workflow_assignment_completion_history_and_idempotence(setup):
    app,client,upstream,audits=setup
    p=create(client);a=add(client,p['id'])
    path=f"{ACTION}/{a['id']}/status"
    assert a['status']=='Pending' and a['assigned_user_id'] is None and len(a['history'])==1
    assert client.put(path,json={'status':'Completed'},headers=auth('analyst')).status_code==400
    response=client.put(path,json={'status':'In Progress','assigned_user_id':2},headers=auth('analyst'))
    assert response.status_code==200
    assert response.get_json()['assigned_user_id']==2
    assert upstream.call_args.kwargs['headers']=={'X-Service-Token':'test-identity-key'}
    assert 'token' not in upstream.call_args.kwargs
    response=client.put(path,json={'status':'Completed'},headers=auth('analyst'))
    done=response.get_json()
    assert response.status_code==200 and done['completed_at']>=a['created_at']
    assert [h['status'] for h in done['history']]==['Pending','In Progress','Completed']
    assert all(h['changed_by']==2 for h in done['history'])
    assert client.put(path,json={'status':'Completed'},headers=auth('analyst')).get_json()==done
    assert client.put(path,json={'status':'Pending'},headers=auth()).status_code==400
    with app.app_context():
        db=get_db()
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE response_action_history SET status='Pending'")
        db.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            db.execute('DELETE FROM response_action_history')
        db.rollback()
    assert sum(e['action']=='PLAYBOOK_ACTION_UPDATED' for e in audits)==2


def test_optional_assignment_and_generic_active_user_role(setup):
    _,client,upstream,_=setup
    p=create(client);a=add(client,p['id'])
    path=f"{ACTION}/{a['id']}/status"
    assert client.put(path,json={'status':'In Progress'},headers=auth('analyst')).status_code==200
    upstream.return_value={'id':4,'role':'Regular User','account_status':'Active'}
    response=client.put(path,json={'assigned_user_id':4},headers=auth('analyst'))
    assert response.status_code==200 and response.get_json()['assigned_user_id']==4
    assert client.put(path,json={'assigned_user_id':None},headers=auth()).status_code==200


def test_timestamps_and_bad_update_fields(setup):
    _,client,_,_=setup
    p=create(client);a=add(client,p['id']);path=f"{ACTION}/{a['id']}/status"
    for body in ({},{'step_number':2},{'action_description':'x'},{'status':[]},{'status':'Failed'},
                 {'completed_at':a['created_at']}):
        assert client.put(path,json=body,headers=auth()).status_code==400
    assert client.put(path,json={'status':'In Progress'},headers=auth()).status_code==200
    for stamp in (None,'2026-01-01','2000-01-01T00:00:00Z','9999-01-01T00:00:00Z'):
        assert client.put(path,json={'status':'Completed','completed_at':stamp},headers=auth()).status_code==400
    response=client.put(path,json={'status':'Completed','completed_at':a['created_at']},headers=auth())
    assert response.status_code==200 and response.get_json()['completed_at']==a['created_at']


@pytest.mark.parametrize('status',[401,403,404,502,503,504])
def test_identity_dependency_failures(setup,status):
    _,client,upstream,_=setup
    p=create(client)
    upstream.side_effect=ApiError(status,'Identity failure')
    assert client.post(f"{BASE}/{p['id']}/actions",json=dict(action_description='Review',step_number=1,assigned_user_id=2),headers=auth()).status_code==status


@pytest.mark.parametrize('value',[None,{}, {'id':True}, {'id':3,'role':'Auditor','account_status':'Active'},
    {'id':2,'role':'Security Analyst','account_status':'Inactive'}])
def test_bad_identity_lookup(setup,value):
    _,client,upstream,_=setup
    p=create(client);upstream.return_value=value
    expected=400 if isinstance(value,dict) and value.get('account_status')=='Inactive' else 502
    assert client.post(f"{BASE}/{p['id']}/actions",json=dict(action_description='Review',step_number=1,assigned_user_id=2),headers=auth()).status_code==expected


def test_deletion_retains_history_blocks_actions_and_protects_users(setup):
    app,client,_,_=setup
    p=create(client);a=add(client,p['id'],assigned_user_id=2)
    path=f"{BASE}/{p['id']}"
    assert client.delete(path,headers=auth('analyst')).status_code==403
    assert client.delete(path,headers=auth()).status_code==200
    assert client.get(path,headers=auth()).status_code==404
    assert client.get(BASE,headers=auth()).get_json()['items']==[]
    assert client.post(path+'/actions',json=dict(action_description='x',step_number=2),headers=auth()).status_code==404
    assert client.put(f"{ACTION}/{a['id']}/status",json={'status':'In Progress'},headers=auth()).status_code==404
    assert client.delete(path,headers=auth()).status_code==404
    with app.app_context():
        db=get_db()
        assert db.execute('SELECT deleted_at FROM playbooks').fetchone()[0]
        assert db.execute('SELECT COUNT(*) FROM response_action_history').fetchone()[0]==1
        assert db.execute('SELECT COUNT(*) FROM response_actions').fetchone()[0]==1
        with pytest.raises(sqlite3.IntegrityError):
            db.execute('DELETE FROM users WHERE id=2')
        db.rollback()


def test_missing_ids_malformed_json_and_uninitialized_schema(setup,tmp_path):
    app,client,_,_=setup
    for method,path in [('get',BASE+'/999'),('delete',BASE+'/999'),('post',BASE+'/999/actions'),('put',ACTION+'/999/status')]:
        assert getattr(client,method)(path,headers=auth()).status_code==404
        assert getattr(client,method)(path.replace('999','0'),headers=auth()).status_code==400
    for raw in ('{bad','[]','null',''):
        assert client.post(BASE,data=raw,content_type='application/json',headers=auth()).status_code==400
    assert client.get(BASE+'/text',headers=auth()).status_code==404
    assert client.patch(BASE+'/1',headers=auth()).status_code==405
    app.config['DATABASE']=str(tmp_path/'absent.db')
    result=app.test_cli_runner().invoke(args=['init-db','--backup',str(tmp_path/'absent-backup.db')])
    assert result.exit_code!=0 and not Path(app.config['DATABASE']).exists()
    assert client.get(BASE,headers=auth()).status_code==503


def test_atomic_history_and_stale_updates(setup):
    app,client,_,_=setup
    p=create(client)
    with patch('app.services.playbooks.repository.PlaybookRepository.record_history',side_effect=sqlite3.OperationalError('test failure')):
        assert client.post(f"{BASE}/{p['id']}/actions",json=dict(action_description='x',step_number=1),headers=auth()).status_code==503
    assert client.get(f"{BASE}/{p['id']}",headers=auth()).get_json()['actions']==[]
    a=add(client,p['id'])
    with app.app_context():
        stale=PlaybookRepository().action(a['id'])
    assert client.put(f"{ACTION}/{a['id']}/status",json={'status':'In Progress'},headers=auth()).status_code==200
    with app.app_context():
        with pytest.raises(ApiError) as caught:
            PlaybookRepository().update_action(a['id'],{'status':'Pending'},stale,1,a['created_at'])
        assert caught.value.status==409
    with patch('app.services.playbooks.repository.PlaybookRepository.record_history',side_effect=sqlite3.OperationalError('test failure')):
        assert client.put(f"{ACTION}/{a['id']}/status",json={'status':'Completed'},headers=auth()).status_code==503
    saved=client.get(f"{BASE}/{p['id']}",headers=auth()).get_json()['actions'][0]
    assert saved['status']=='In Progress' and len(saved['history'])==2


def test_assignment_config_and_fk_race(setup):
    app,client,upstream,_=setup
    p=create(client)
    upstream.return_value={'id':999,'role':'Security Analyst','account_status':'Active'}
    body=dict(action_description='x',step_number=1,assigned_user_id=999)
    assert client.post(f"{BASE}/{p['id']}/actions",json=body,headers=auth()).status_code==409
    app.config['NOTIFICATION_IDENTITY_TOKEN']=''
    assert client.post(f"{BASE}/{p['id']}/actions",json=body,headers=auth()).status_code==503
