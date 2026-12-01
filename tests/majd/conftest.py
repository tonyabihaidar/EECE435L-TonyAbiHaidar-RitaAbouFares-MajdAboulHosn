"""Test setup for Majd Aboul Hosn's Service 7-9 suites.

Makes the helper modules in this folder importable from each service subfolder
and makes the application package importable when pytest is started from a
service directory. Every suite builds its apps with temporary databases, so
instance/security.db and other demonstration data are never touched.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
for path in (HERE, HERE.parents[1]):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))
