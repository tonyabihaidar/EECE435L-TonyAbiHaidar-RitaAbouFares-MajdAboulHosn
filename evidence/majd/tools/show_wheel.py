"""Show what `make package` generated for a service: archives, wheel contents and metadata.

    python evidence/majd/tools/show_wheel.py <vulnerabilities|notifications|playbooks>
"""
from pathlib import Path
import sys
import zipfile

service = sys.argv[1]
dist = Path(__file__).resolve().parents[3] / 'app' / 'services' / service / 'dist'
print(f'Generated files in app/services/{service}/dist:')
for item in sorted(dist.iterdir()):
    print(f'  {item.name:<55} {item.stat().st_size:>8,} bytes')
wheel = zipfile.ZipFile(next(dist.glob('*.whl')))
print('\nWheel contents:')
for name in wheel.namelist():
    print('  ' + name)
metadata = next(n for n in wheel.namelist() if n.endswith('METADATA'))
print('\nMETADATA (first lines):')
for line in wheel.read(metadata).decode().splitlines()[:12]:
    print('  ' + line)
