"""Live demonstration on the running Compose stack (Majd Aboul Hosn, Sprint 2).

    python docker/majd/live_demo.py status     every error status code on Services 7-9
    python docker/majd/live_demo.py health     /health and /ready while dependencies go down and up
    python docker/majd/live_demo.py breaker    Service 7's Assets breaker: closed -> open -> half_open -> closed

Uses the administrator from docker/majd/majd-admin.env (never printed) and creates
one test account per role. Containers are stopped and started with `docker`.
"""
import json
import secrets
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
ADMIN = dict(line.split('=', 1) for line in (HERE / 'majd-admin.env').read_text().splitlines()
             if '=' in line and not line.startswith('#'))
V, N, P = 8004, 8005, 8006


def call(port, path, token=None, body=None, method='GET', raw=None):
    headers = {}
    if token:
        headers['Authorization'] = token if ' ' in token else 'Bearer ' + token
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    elif raw is not None:
        headers['Content-Type'] = 'application/json'
    started = time.perf_counter()
    try:
        with urlopen(Request(f'http://127.0.0.1:{port}{path}', data=data, headers=headers, method=method), timeout=15) as r:
            status, payload, hdrs = r.status, json.loads(r.read()), dict(r.headers)
    except HTTPError as exc:
        status, payload, hdrs = exc.code, json.loads(exc.read()), dict(exc.headers)
    except URLError as exc:
        status, payload, hdrs = None, {'connection': type(exc.reason).__name__}, {}
    return status, payload, hdrs, round((time.perf_counter() - started) * 1000)


def show(label, port, path, result, keys=None, headers=()):
    status, body, hdrs, ms = result
    if keys and isinstance(body, dict):
        body = {k: body[k] for k in keys if k in body}
    extra = ''.join(f'  [{h}: {hdrs[h]}]' for h in headers if h in hdrs)
    print(f'{label}\n  {path} on :{port} -> HTTP {status} in {ms} ms{extra}\n  {json.dumps(body)[:330]}\n')


def docker(*args):
    print('$ docker ' + ' '.join(args))
    out = subprocess.run(['docker', *args], capture_output=True, text=True)
    print('  ' + (out.stdout + out.stderr).strip().replace('\n', '\n  ') + '\n')


def wait_healthy(name):
    for _ in range(60):
        if subprocess.run(['docker', 'inspect', '-f', '{{.State.Health.Status}}', name],
                          capture_output=True, text=True).stdout.strip() == 'healthy':
            return
        time.sleep(2)
    raise SystemExit(name + ' not healthy')


def role_tokens():
    """Administrator token, plus a fresh test account (random password) per other role."""
    status, admin, *_ = call(8000, '/TonyAbiHaidar/users/login', method='POST',
                             body={'identifier': ADMIN['ADMIN_USERNAME'], 'password': ADMIN['ADMIN_PASSWORD']})
    assert status == 200, admin
    result = {'Administrator': admin['access_token']}
    for role in ('Security Analyst', 'Auditor', 'Regular User'):
        name = 'live_' + role.split()[-1].lower() + secrets.token_hex(3)
        password = 'Live-' + secrets.token_urlsafe(12) + '7!'
        status, created, *_ = call(8000, '/TonyAbiHaidar/users/register', result['Administrator'], method='POST', body={
            'full_name': f'Live demo {role}', 'username': name, 'email': name + '@example.test', 'department': 'SOC',
            'role': role, 'password': password})
        assert status == 201, created
        status, login, *_ = call(8000, '/TonyAbiHaidar/users/login', method='POST', body={'identifier': name, 'password': password})
        assert status == 200, login
        result[role] = login['access_token']
    return result


def status_codes():
    t = role_tokens()
    admin, analyst, auditor, regular = (t[r] for r in ('Administrator', 'Security Analyst', 'Auditor', 'Regular User'))
    base = '/MajdAboulHosn/vulnerabilities'
    print('=== 400 Bad Request ===\n')
    show('Service 7: CVSS outside 0-10', V, base, call(V, base, admin, method='POST', body={
        'title': 'x', 'description': 'x', 'cve_id': 'CVE-2024-6387', 'cvss_score': 11, 'severity': 'High',
        'asset_id': 1, 'discovery_source': 'demo'}))
    show('Service 8: malformed JSON body', N, '/MajdAboulHosn/notifications', call(N, '/MajdAboulHosn/notifications', admin,
         method='POST', raw=b'{"user_id": 1,'))
    show('Service 9: missing required fields', P, '/MajdAboulHosn/playbooks', call(P, '/MajdAboulHosn/playbooks', admin,
         method='POST', body={'name': 'Only a name'}))
    print('=== 401 Unauthorized ===\n')
    show('Service 7: no Authorization header', V, base, call(V, base))
    show('Service 8: unknown bearer token', N, '/MajdAboulHosn/notifications/1', call(N, '/MajdAboulHosn/notifications/1', 'not-a-real-token'))
    show('Service 9: wrong scheme (Basic)', P, '/MajdAboulHosn/playbooks', call(P, '/MajdAboulHosn/playbooks', 'Basic YWRtaW46eA=='))
    print('=== 403 Forbidden ===\n')
    show('Service 7: Regular User may not read vulnerabilities', V, base, call(V, base, regular))
    show('Service 8: Analyst may not delete notifications', N, '/MajdAboulHosn/notifications/1',
         call(N, '/MajdAboulHosn/notifications/1', analyst, method='DELETE'))
    show('Service 9: Auditor may not create playbooks', P, '/MajdAboulHosn/playbooks', call(P, '/MajdAboulHosn/playbooks', auditor,
         method='POST', body={'name': 'x', 'description': 'x', 'incident_category': 'x', 'severity': 'Low'}))
    print('=== 404 Not Found ===\n')
    show('Service 7: vulnerability id that does not exist', V, base + '/987654', call(V, base + '/987654', admin))
    show('Service 8: unknown endpoint', N, '/MajdAboulHosn/no-such-endpoint', call(N, '/MajdAboulHosn/no-such-endpoint', admin))
    show('Service 9: action id that does not exist', P, '/MajdAboulHosn/actions/987654/status',
         call(P, '/MajdAboulHosn/actions/987654/status', admin, method='PUT', body={'status': 'In Progress'}))
    print('=== 405 Method Not Allowed ===\n')
    show('Service 7: PATCH is not supported', V, base + '/1', call(V, base + '/1', admin, method='PATCH'))
    print('=== 500 Internal Server Error (fault-injection route, MAJD_FAULT_INJECTION=true) ===\n')
    for port, prefix in ((V, 'vulnerabilities'), (N, 'notifications'), (P, 'playbooks')):
        path = f'/MajdAboulHosn/{prefix}/_diagnostics/server-error'
        show(f'Service {port - 7997}: unexpected exception; body hides the details', port, path, call(port, path, admin))
    log = (lambda r: r.stdout + r.stderr)(subprocess.run(['docker', 'logs', '--tail', '80', 'majd-vulnerabilities'],
                                                       capture_output=True, text=True)).splitlines()
    picked = [l for l in log if 'Unhandled' in l][-1:] + [l for l in log if l.startswith('RuntimeError')][-1:]
    print('Server log of Service 7 (the same error_id; details stay on the server):\n  ' + '\n  '.join(picked) + '\n')
    print('=== 503 Service Unavailable ===\n')
    docker('stop', 'majd-identity')
    show('Service 7 while Identity is stopped', V, base, call(V, base, admin))
    show('Service 9 while Identity is stopped', P, '/MajdAboulHosn/playbooks', call(P, '/MajdAboulHosn/playbooks', admin))
    docker('start', 'majd-identity')
    wait_healthy('majd-identity')
    show('Service 7 after Identity is back', V, base + '/1', call(V, base + '/1', admin), keys=['id', 'cve_id'])


def health():
    for port, prefix in ((V, 'vulnerabilities'), (N, 'notifications'), (P, 'playbooks')):
        show(f'Liveness of Service {port - 7997}', port, f'/MajdAboulHosn/{prefix}/health',
             call(port, f'/MajdAboulHosn/{prefix}/health'))
        show(f'Readiness of Service {port - 7997} (all dependencies up)', port, f'/MajdAboulHosn/{prefix}/ready',
             call(port, f'/MajdAboulHosn/{prefix}/ready'), keys=['status', 'message', 'checks'])
    docker('stop', 'majd-audit')
    show('Service 8 with Audit stopped (non-critical) -> degraded', N, '/MajdAboulHosn/notifications/ready',
         call(N, '/MajdAboulHosn/notifications/ready'), keys=['status', 'message'])
    docker('stop', 'majd-assets')
    show('Service 7 with Assets stopped (critical) -> not ready', V, '/MajdAboulHosn/vulnerabilities/ready',
         call(V, '/MajdAboulHosn/vulnerabilities/ready'), keys=['status', 'message'])
    show('Service 7 liveness is still OK (the process itself is fine)', V, '/MajdAboulHosn/vulnerabilities/health',
         call(V, '/MajdAboulHosn/vulnerabilities/health'), keys=['status'])
    docker('start', 'majd-audit', 'majd-assets')
    wait_healthy('majd-assets')
    wait_healthy('majd-audit')
    show('Service 7 after Assets and Audit are back', V, '/MajdAboulHosn/vulnerabilities/ready',
         call(V, '/MajdAboulHosn/vulnerabilities/ready'), keys=['status', 'message'])


def breaker():
    t = role_tokens()
    admin = t['Administrator']
    base = '/MajdAboulHosn/vulnerabilities'
    states = lambda: next(b for b in call(V, base + '/_diagnostics/breakers')[1]['breakers'] if b['name'] == 'assets')
    body = {'title': 'Breaker demo', 'description': 'Created during the breaker demo', 'cve_id': 'CVE-2023-44487',
            'cvss_score': 7.5, 'severity': 'High', 'asset_id': 1, 'discovery_source': 'Live demo'}
    show('Closed: Assets is up', V, base, call(V, base, admin, method='POST', body=body), keys=['id', 'cve_id'])
    print('state:', json.dumps({k: states()[k] for k in ('state', 'consecutive_failures')}), '\n')
    docker('stop', 'majd-assets')
    for attempt in (1, 2, 3):
        show(f'Closed, failure {attempt}/3: the call reaches the network and fails', V, base,
             call(V, base, admin, method='POST', body=body))
    print('state:', json.dumps({k: states()[k] for k in ('state', 'consecutive_failures', 'retry_after_seconds')}), '\n')
    show('Open: rejected immediately, Assets is not called', V, base, call(V, base, admin, method='POST', body=body),
         headers=['Retry-After'])
    show('Open: readiness shows the open breaker', V, base + '/ready', call(V, base + '/ready'), keys=['status', 'message'])
    docker('start', 'majd-assets')
    wait_healthy('majd-assets')
    wait = states()['retry_after_seconds'] or 0
    print(f'Waiting {wait + 1} s for the reset timeout...\n')
    time.sleep(wait + 1)
    show('Half-open trial call succeeds -> closed', V, base, call(V, base, admin, method='POST', body=body), keys=['id', 'cve_id'])
    final = states()
    print('state:', json.dumps({'state': final['state'], 'rejected_calls': final['rejected_calls'],
                                'transitions': [(x['from_state'], x['to_state'], x['reason']) for x in final['transitions']]},
                               indent=1), '\n')
    log = subprocess.run(['docker', 'logs', '--tail', '60', 'majd-vulnerabilities'], capture_output=True, text=True)
    print('Service 7 log lines:\n  ' + '\n  '.join(l for l in (log.stdout + log.stderr).splitlines() if 'Circuit breaker' in l))


def recommend():
    t = role_tokens()
    analyst = t['Security Analyst']
    path = '/MajdAboulHosn/playbooks/recommendations'
    for label, body in (('Critical exploitation on the Critical asset 1 (asset and vulnerability context used)',
                         {'incident_category': 'Vulnerability exploitation', 'severity': 'Critical', 'asset_id': 1}),
                        ('Low-severity incident with no matching playbook and no asset',
                         {'incident_category': 'Insider threat', 'severity': 'Low'})):
        status, result, _, ms = call(P, path, analyst, method='POST', body=body)
        print(f'{label}\n  POST :{P}{path} as Security Analyst  {json.dumps(body)}\n  -> HTTP {status} in {ms} ms')
        p, ctx = result['priority'], result['context']
        print(f"  priority: {p['level']} (score {p['score']}, respond within {p['respond_within_hours']} h)")
        for factor in p['factors']:
            print(f'     + {factor}')
        print(f"  context: sources {ctx['sources']}, open vulnerabilities {ctx['vulnerabilities']['open']}, "
              f"max CVSS {ctx['vulnerabilities']['max_cvss']}")
        for item in result['playbooks'] or [{'name': '(none above the match threshold)', 'match_score': '-', 'reasons': []}]:
            print(f"  playbook: {item['name']}  match {item['match_score']}  {item['reasons']}")
        for step in result['next_steps']:
            print(f'     > {step}')
        print()
    status, result, _, ms = call(P, path, t['Auditor'], method='POST', body={'incident_category': 'Malware', 'severity': 'High'})
    print(f'Auditor is not allowed\n  POST :{P}{path} as Auditor -> HTTP {status}  {json.dumps(result)}')


if __name__ == '__main__':
    {'status': status_codes, 'health': health, 'breaker': breaker, 'recommend': recommend}[sys.argv[1]]()
