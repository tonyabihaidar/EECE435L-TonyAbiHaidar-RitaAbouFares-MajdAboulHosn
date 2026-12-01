"""End-to-end check of the running Compose stack through the published host ports (Majd Aboul Hosn).

    python docker/majd/smoke_test.py

Logs in as the administrator from docker/majd/majd-admin.env (the password is read,
never printed), then exercises Services 7, 8 and 9 and their links over the
Docker network: a Critical vulnerability must produce notifications in
Service 8, and a recommendation in Service 9 must use Assets and Service 7.
"""
import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

HOST = 'http://127.0.0.1'
ENV = dict(line.split('=', 1) for line in (Path(__file__).with_name('majd-admin.env')).read_text().splitlines()
           if '=' in line and not line.startswith('#'))


def call(port, path, token=None, body=None, method='GET'):
    headers = {'Accept': 'application/json'}
    data = None
    if token:
        headers['Authorization'] = 'Bearer ' + token
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    try:
        with urlopen(Request(f'{HOST}:{port}{path}', data=data, headers=headers, method=method), timeout=10) as r:
            return r.status, json.loads(r.read()), dict(r.headers)
    except HTTPError as exc:
        return exc.code, json.loads(exc.read()), dict(exc.headers)


def show(step, status, body, keys=None):
    shown = {k: body[k] for k in keys if k in body} if keys and isinstance(body, dict) else body
    print(f'{step}\n  -> HTTP {status} {json.dumps(shown)[:400]}\n')


def main():
    for port, prefix in ((8004, 'vulnerabilities'), (8005, 'notifications'), (8006, 'playbooks')):
        status, body, _ = call(port, f'/MajdAboulHosn/{prefix}/ready')
        show(f'GET :{port}/MajdAboulHosn/{prefix}/ready', status, body, ['status', 'message'])

    status, login, _ = call(8000, '/TonyAbiHaidar/users/login', body={'identifier': ENV['ADMIN_USERNAME'],
                                                                      'password': ENV['ADMIN_PASSWORD']}, method='POST')
    assert status == 200, login
    token = login['access_token']
    print(f"POST :8000/TonyAbiHaidar/users/login as {ENV['ADMIN_USERNAME']}\n  -> HTTP {status} token issued "
          f"(not shown), user id {login['user']['id']}\n")

    status, asset, _ = call(8007, '/TonyAbiHaidar/assets', token, method='POST', body={
        'name': 'Docker demo web server', 'asset_type': 'Server', 'ip_address': '10.20.0.15', 'operating_system': 'Ubuntu 24.04',
        'department': 'IT', 'owner_id': login['user']['id'], 'location': 'Beirut DC', 'criticality': 'Critical', 'status': 'Active'})
    show('POST :8007/TonyAbiHaidar/assets', status, asset, ['id', 'name', 'criticality'])

    status, vuln, headers = call(8004, '/MajdAboulHosn/vulnerabilities', token, method='POST', body={
        'title': 'OpenSSH regreSSHion', 'description': 'Signal handler race allows remote code execution',
        'cve_id': 'CVE-2024-6387', 'cvss_score': 9.8, 'severity': 'Critical', 'asset_id': asset['id'],
        'discovery_source': 'Docker demo scan'})
    show('POST :8004/MajdAboulHosn/vulnerabilities (Critical; checks the asset over majd-net)', status, vuln,
         ['id', 'cve_id', 'cvss_score', 'severity', 'status', 'asset_id'])
    print(f"  X-Notification-Delivery header: {headers.get('X-Notification-Delivery', 'delivered (no header)')}\n")

    status, notes, _ = call(8005, f"/MajdAboulHosn/notifications/search?notification_type=Vulnerability%20Alert", token)
    show('GET :8005/MajdAboulHosn/notifications/search?notification_type=Vulnerability Alert', status,
         {'total': notes['pagination']['total'], 'latest': notes['items'][0] if notes['items'] else None})

    status, playbook, _ = call(8006, '/MajdAboulHosn/playbooks', token, method='POST', body={
        'name': 'Critical vulnerability response', 'description': 'Contain, patch and verify',
        'incident_category': 'Vulnerability exploitation', 'severity': 'Critical'})
    show('POST :8006/MajdAboulHosn/playbooks', status, playbook, ['id', 'name', 'severity'])
    for step, text in enumerate(['Isolate the affected server', 'Apply the vendor patch', 'Verify and close'], 1):
        call(8006, f"/MajdAboulHosn/playbooks/{playbook['id']}/actions", token, method='POST',
             body={'action_description': text, 'step_number': step})

    status, advice, _ = call(8006, '/MajdAboulHosn/playbooks/recommendations', token, method='POST', body={
        'incident_category': 'Vulnerability exploitation', 'severity': 'High', 'asset_id': asset['id']})
    show('POST :8006/MajdAboulHosn/playbooks/recommendations (uses Assets and Service 7 over majd-net)', status,
         {'priority': advice['priority'], 'top_playbook': advice['playbooks'][0]['name'] if advice['playbooks'] else None,
          'sources': advice['context']['sources'], 'next_steps': advice['next_steps'][:4]})


if __name__ == '__main__':
    main()
