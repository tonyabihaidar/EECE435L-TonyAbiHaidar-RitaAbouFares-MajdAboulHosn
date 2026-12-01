"""Print a before/after view of the profiling results of one service.

    python evidence/majd/tools/profile_report.py <service> timing|lines|memory

Reads profiling/majd/results/{before,after}/<service>_*.txt produced by
profiling/majd/profile_service.py.
"""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3] / 'profiling' / 'majd' / 'results'
KEY = {'vulnerabilities': ['list_all', 'page'], 'notifications': ['by_user', 'search', 'page'],
       'playbooks': ['get', 'public_action', 'history', 'histories']}


def read(label, kind):
    return (ROOT / label / f'{service}_{kind}.txt').read_text(encoding='utf-8')


def timing():
    rows = {label: json.loads(read(label, 'timing')) for label in ('before', 'after')}
    print(f'{service}: same workload of {rows["before"]["requests"]} requests, 5 runs each (median)\n')
    print(f'{"":14}{"runs (s)":44}{"median (s)":>12}{"ms/request":>12}{"bytes":>11}')
    for label, row in rows.items():
        runs = ', '.join(f'{r:.3f}' for r in row['runs_seconds'])
        print(f'{label:14}{runs:44}{row["median_seconds"]:>12.3f}{row["ms_per_request"]:>12.2f}{row["response_bytes"]:>11,}')
    speed = rows['before']['ms_per_request'] / rows['after']['ms_per_request']
    print(f'\nspeed-up: {speed:.1f}x   identical response size: {rows["before"]["response_bytes"] == rows["after"]["response_bytes"]}')
    for label in ('before', 'after'):
        calls = re.search(r'(\d+) function calls', read(label, 'cprofile')).group(1)
        print(f'{label:7} cProfile total: {int(calls):,} function calls')


def lines():
    for label in ('before', 'after'):
        text = read(label, 'lines')
        print(f'===== line_profiler {label.upper()} (times in ms) =====')
        for block in text.split('Total time:')[1:]:
            match = re.search(r'Function: ([\w.<>]+) at line', block)
            if not match or match.group(1).split('.')[-1] not in KEY[service]:
                continue
            body = [l for l in block.splitlines()
                    if re.match(r'^\s+\d+\s+\d+\s', l) or l.lstrip().startswith(('Function:', 'Line #'))]
            print('Total time:' + block.splitlines()[0])
            print('\n'.join(l.rstrip()[:150] for l in body[:12]))
            print()


def memory():
    for label in ('before', 'after'):
        text = read(label, 'memory').splitlines()
        print(f'===== {label.upper()} =====')
        print('\n'.join(line for line in text[1:] if line.strip()))
        print()


service, what = sys.argv[1], sys.argv[2]
{'timing': timing, 'lines': lines, 'memory': memory}[what]()
