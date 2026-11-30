"""Service 7 health and readiness checks (Sprint 2 enhancement) - Majd Aboul Hosn."""
from types import SimpleNamespace

import pytest

from app.services.vulnerabilities import create_app
from health_cases import *  # noqa: F401,F403  (shared readiness scenarios)


@pytest.fixture
def service():
    return SimpleNamespace(create_app=create_app, prefix='/MajdAboulHosn/vulnerabilities',
                           dependencies={'assets'}, required_settings=[], init_args=lambda tmp: [])
