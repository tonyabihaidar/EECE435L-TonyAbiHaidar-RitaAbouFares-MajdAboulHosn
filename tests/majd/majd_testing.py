"""Shared constants for Majd Aboul Hosn's Service 7-9 test suites.

Paths are resolved from this file, so the suites run the same from the
repository root or from a service directory (as the service Makefiles do).
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / 'app' / 'database' / 'schema.sql'
