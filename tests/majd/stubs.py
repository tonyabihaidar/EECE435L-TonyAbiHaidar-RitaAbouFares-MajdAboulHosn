"""A switchable local HTTP server standing in for Identity and Assets.

Used by the circuit-breaker tests: ``stub.down = True`` makes every route answer
503 (as a crashed dependency behind a proxy would), and ``stub.hits`` counts the
calls that really reached the server, which shows when a breaker short-circuits.
"""
from collections import Counter
from contextlib import contextmanager
from threading import Thread

from flask import Flask, jsonify, request
from werkzeug.serving import make_server

from majd_testing import ROLE_IDS, fake_identity


class DependencyStub:
    def __init__(self):
        self.down = False          # True: every route answers 503
        self.down_for = set()      # or only these: 'identity', 'lookup', 'recipients', 'assets', 'vulnerabilities'
        self.hits = Counter()
        self.url = None
        self.asset_criticality = {1: 'Critical', 2: 'Low'}   # assets that exist
        self.vulnerabilities = []                            # what Service 7 search returns


@contextmanager
def running_stub():
    stub = DependencyStub()
    app = Flask('majd_dependency_stub')

    def guard(kind):
        stub.hits[kind] += 1
        if stub.down or kind in stub.down_for:
            return jsonify(status='error', message='dependency down'), 503
        return None

    @app.get('/RitaAbouFares/identity')
    def whoami():
        failure = guard('identity')
        if failure:
            return failure
        token = request.headers.get('Authorization', '').partition(' ')[2]
        identity = fake_identity(token)
        return (jsonify(identity), 200) if identity else (jsonify(status='error', message='Invalid token'), 401)

    @app.get('/MajdAboulHosn/internal/users/<int:user_id>')
    def lookup(user_id):
        failure = guard('lookup')
        if failure:
            return failure
        role = {v: k for k, v in ROLE_IDS.items()}.get(user_id)
        if role is None:
            return jsonify(status='error', message='User not found'), 404
        return jsonify(id=user_id, role=role, account_status='Active')

    @app.get('/MajdAboulHosn/internal/alert-recipients')
    def recipients():
        failure = guard('recipients')
        if failure:
            return failure
        return jsonify(items=[dict(id=1, role='Administrator', account_status='Active'),
                              dict(id=2, role='Security Analyst', account_status='Active')])

    @app.get('/TonyAbiHaidar/assets/<int:asset_id>')
    def asset(asset_id):
        failure = guard('assets')
        if failure:
            return failure
        if asset_id not in stub.asset_criticality:
            return jsonify(status='error', message='Asset not found'), 404
        return jsonify(id=asset_id, name='Lab server', criticality=stub.asset_criticality[asset_id])

    @app.get('/MajdAboulHosn/vulnerabilities/search')
    def vulnerability_search():
        failure = guard('vulnerabilities')
        if failure:
            return failure
        asset_id = int(request.args['asset_id'])
        items = [v for v in stub.vulnerabilities if v['asset_id'] == asset_id]
        return jsonify(items=items, pagination={'page': 1, 'page_size': 500, 'total': len(items), 'pages': 1},
                       next=None)

    server = make_server('127.0.0.1', 0, app, threaded=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stub.url = f'http://127.0.0.1:{server.server_port}'
    try:
        yield stub
    finally:
        server.shutdown()
        thread.join(timeout=5)


class FakeClock:
    """Monotonic clock the tests can move forward instead of sleeping."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds
