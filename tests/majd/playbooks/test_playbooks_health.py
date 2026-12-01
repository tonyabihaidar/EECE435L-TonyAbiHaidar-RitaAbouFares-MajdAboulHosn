"""Service 9 health and readiness checks (Sprint 2 enhancement) - Majd Aboul Hosn."""
from types import SimpleNamespace

import pytest

from app.services.playbooks import create_app
from health_cases import *  # noqa: F401,F403  (shared readiness scenarios)


@pytest.fixture
def service():
    return SimpleNamespace(create_app=create_app, prefix='/MajdAboulHosn/playbooks',
                           dependencies={'assignee_lookup'}, required_settings=['NOTIFICATION_IDENTITY_TOKEN'],
                           init_args=lambda tmp: ['--backup', str(tmp / 'backup.db')])
