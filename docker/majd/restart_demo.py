"""Stop/restart and persistence demonstration for the Compose stack (Majd Aboul Hosn).

    python docker/majd/restart_demo.py

1. reads vulnerability 1 through Service 7 (port 8004);
2. stops the Service 7 container: port 8004 refuses connections, and Service 9's
   recommendation still answers but reports the vulnerabilities source as unavailable;
3. starts it again, waits for the Docker health check, and reads the same record;
4. recreates the whole stack (docker compose down, then up, keeping the volume) and
   reads the record once more, proving the data lives on the majd-data volume.
"""
import json
import subprocess
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
COMPOSE = ['docker', 'compose', '-f', str(HERE / 'compose.yaml')]
ADMIN = dict(line.split('=', 1) for line in (HERE / 'majd-admin.env').read_text().splitlines()
             if '=' in line and not line.startswith('#'))


def call(port, path, token=None, body=None, method='GET'):
    headers = {'Content-Type': 'application/json'} if body is not None else {}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    data = json.dumps(body).encode() if body is not None else None
    try:
        with urlopen(Request(f'http://127.0.0.1:{port}{path}', data=data, headers=headers, method=method), timeout=10) as r:
            return r.status, json.loads(r.read())
    except HTTPError as exc:
        return exc.code, json.loads(exc.read())
    except (URLError, ConnectionError) as exc:
        return None, f'connection failed ({type(getattr(exc, "reason", exc)).__name__})'


def run(*command):
    print('$ ' + ' '.join(command).replace(str(HERE / 'compose.yaml'), 'docker/majd/compose.yaml'))
    result = subprocess.run(command, capture_output=True, text=True)
    output = (result.stdout + result.stderr).strip()
    if output:
        print('  ' + output.replace('\n', '\n  '))


def wait_healthy(name, limit=90):
    start = time.time()
    while time.time() - start < limit:
        state = subprocess.run(['docker', 'inspect', '-f', '{{.State.Health.Status}}', name],
                               capture_output=True, text=True).stdout.strip()
        if state == 'healthy':
            print(f'  {name} is healthy after {time.time() - start:.0f} s')
            return
        time.sleep(2)
    raise SystemExit(f'{name} did not become healthy')


def login():
    status, body = call(8000, '/TonyAbiHaidar/users/login', body={'identifier': ADMIN['ADMIN_USERNAME'],
                                                                  'password': ADMIN['ADMIN_PASSWORD']}, method='POST')
    assert status == 200, body
    return body['access_token']


def read_record(token, label):
    status, body = call(8004, '/MajdAboulHosn/vulnerabilities/1', token)
    shown = {k: body[k] for k in ('id', 'cve_id', 'severity', 'status')} if status == 200 else body
    print(f'{label}: GET :8004/MajdAboulHosn/vulnerabilities/1 -> {status} {shown}\n')


def main():
    token = login()
    read_record(token, '1. Before stopping')

    run('docker', 'stop', 'majd-vulnerabilities')
    run('docker', 'ps', '-a', '--filter', 'name=majd-vulnerabilities', '--format', '{{.Names}}  {{.Status}}')
    read_record(token, '2. While stopped')
    status, body = call(8006, '/MajdAboulHosn/playbooks/recommendations', token, method='POST',
                        body={'incident_category': 'Vulnerability exploitation', 'severity': 'High', 'asset_id': 1})
    print(f"   Service 9 recommendation while Service 7 is down -> {status}, priority {body['priority']['level']}, "
          f"sources {body['context']['sources']}\n")

    run('docker', 'start', 'majd-vulnerabilities')
    wait_healthy('majd-vulnerabilities')
    read_record(token, '3. After docker start')

    run(*COMPOSE, 'down')
    run(*COMPOSE, 'up', '-d')
    for name in ('majd-identity', 'majd-vulnerabilities'):
        wait_healthy(name)
    read_record(login(), '4. After docker compose down + up (same majd-data volume)')


if __name__ == '__main__':
    main()
