"""Delivery failure semantics and credential separation without live dependencies."""
from pathlib import Path
import json
import sqlite3
from unittest.mock import patch

import pytest
from flask import g

from app.common.errors import ApiError
from app.common.notification_delivery import notification_event
from app.services.notifications import create_app


@pytest.fixture
def app(tmp_path):
    return create_app({'TESTING':True,'DATABASE':str(tmp_path/'unused.db'),'AUDIT_ENABLED':False,
        'NOTIFICATIONS_ENABLED':True,'NOTIFICATION_OUTBOX':str(tmp_path/'outbox.db'),
        'NOTIFICATION_INGEST_TOKEN':'private-test-ingest'})


def pending(app):
    with sqlite3.connect(app.config['NOTIFICATION_OUTBOX']) as db:
        return [json.loads(row[0]) for row in db.execute('SELECT payload FROM notification_outbox')]


def test_outage_replay_retains_uuid_and_never_stores_bearer(app):
    with app.test_request_context('/incidents/12/assign',headers={'Authorization':'Bearer private-user-token'}), patch(
        'app.common.notification_delivery.request_json',side_effect=ApiError(503,'offline')):
        notification_event('INCIDENT_ASSIGNED',12,'High',2)
        assert g.notification_delivery=='queued'
    saved=pending(app)[0]
    assert 'private-user-token' not in json.dumps(saved) and 'private-test-ingest' not in json.dumps(saved)
    with patch('app.common.notification_delivery.request_json',return_value={'event_id':saved['event_id'],'accepted':True}) as http:
        result=app.test_cli_runner().invoke(args=['flush-notifications'])
    assert result.exit_code==0 and pending(app)==[]
    assert http.call_args.kwargs['payload']==saved
    assert http.call_args.kwargs['headers']=={'X-Service-Token':'private-test-ingest'}
    assert 'token' not in http.call_args.kwargs


def test_bad_ack_and_failed_flush_retain_event(app):
    with app.test_request_context('/source'),patch('app.common.notification_delivery.request_json',return_value={}):
        notification_event('CRITICAL_THREAT',1,'Critical')
        assert g.notification_delivery=='queued'
    before=pending(app)
    with patch('app.common.notification_delivery.request_json',side_effect=ApiError(503,'offline')):
        result=app.test_cli_runner().invoke(args=['flush-notifications'])
    assert result.exit_code!=0 and pending(app)==before


def test_disabled_emission_does_nothing(app):
    app.config['NOTIFICATIONS_ENABLED']=False
    with app.test_request_context('/source'),patch('app.common.notification_delivery.request_json') as http:
        notification_event('USER_CREATED',1,'Low',1)
        http.assert_not_called()
    assert not Path(app.config['NOTIFICATION_OUTBOX']).exists()


def test_outbox_failure_does_not_raise_into_business_operation(app):
    with app.test_request_context('/source'),patch('app.common.notification_delivery.outbox',side_effect=sqlite3.OperationalError('disk')):
        notification_event('CRITICAL_THREAT',1,'Critical')
        assert g.notification_delivery=='failed'
