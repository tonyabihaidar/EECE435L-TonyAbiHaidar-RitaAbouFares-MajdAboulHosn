"""Service 8 health and readiness checks (Sprint 2 enhancement) - Majd Aboul Hosn."""
from types import SimpleNamespace

import pytest

from app.services.notifications import create_app
from health_cases import *  # noqa: F401,F403  (shared readiness scenarios)


@pytest.fixture
def service():
    return SimpleNamespace(create_app=create_app, prefix='/MajdAboulHosn/notifications',
                           dependencies={'recipient_lookup'},
                           required_settings=['NOTIFICATION_INGEST_TOKEN', 'NOTIFICATION_IDENTITY_TOKEN'],
                           init_args=lambda tmp: [])
