"""TOTP multi-factor authentication: enrollment, verification and enforcement."""
import time

import pyotp
import pytest

from app.common.errors import ApiError
from app.services.users import mfa as mfa_module
from app.services.users.mfa import MAX_CHALLENGE_ATTEMPTS, MfaService

PREFIX = "/TonyAbiHaidar/users"
PASSWORD = "CorrectHorse12"
NOW = 1_800_000_000.0  # Fixed instant aligned to a 30 s step.


class Clock:
    """Controllable clock so codes for exact time steps can be generated."""

    def __init__(self, start=NOW):
        self.value = start

    def __call__(self):
        return self.value

    def advance(self, seconds=30):
        self.value += seconds


@pytest.fixture
def clock(monkeypatch):
    fake = Clock()
    original = MfaService.__init__

    def with_fake_clock(self, repo=None, clock=None):
        original(self, repo, clock=fake)
    monkeypatch.setattr(MfaService, "__init__", with_fake_clock)
    return fake


def code_at(secret, moment):
    return pyotp.TOTP(secret).at(moment)


@pytest.fixture
def enrolled(client, admin, clock):
    """Administrator with MFA fully enabled: (headers, secret)."""
    _, headers = admin
    secret = client.post(PREFIX + "/mfa/enroll", headers=headers).get_json()["secret"]
    response = client.post(PREFIX + "/mfa/verify", headers=headers, json={"code": code_at(secret, clock())})
    assert response.status_code == 200
    clock.advance()
    return headers, secret


# --- unit level --------------------------------------------------------------

@pytest.mark.parametrize("offset, accepted", [(-60, False), (-30, True), (0, True), (30, True), (60, False)])
def test_code_accepted_only_within_one_step_of_drift(offset, accepted):
    secret = pyotp.random_base32()
    service = MfaService(repo=object(), clock=lambda: NOW)
    step = service.matching_step(secret, code_at(secret, NOW + offset))
    assert (step is not None) is accepted
    if accepted:
        assert step == int((NOW + offset) // 30)


@pytest.mark.parametrize("bad", [None, 123456, "", "12345", "1234567", "abcdef", "12 456"])
def test_code_format_validation(bad):
    with pytest.raises(ApiError) as caught:
        MfaService._code(bad)
    assert caught.value.status == 400


# --- enrollment --------------------------------------------------------------

def test_enroll_returns_secret_and_provisioning_uri(client, admin):
    response = client.post(PREFIX + "/mfa/enroll", headers=admin[1])
    body = response.get_json()
    assert response.status_code == 201 and body["enabled"] is False
    assert body["otpauth_uri"].startswith("otpauth://totp/") and "issuer=SecurityIncidentSystem" in body["otpauth_uri"]
    assert len(body["secret"]) >= 16


def test_enrollment_is_admin_only(client, regular):
    assert client.post(PREFIX + "/mfa/enroll", headers=regular[1]).status_code == 403
    assert client.post(PREFIX + "/mfa/enroll").status_code == 401


def test_verify_without_enrollment_is_404(client, admin):
    response = client.post(PREFIX + "/mfa/verify", headers=admin[1], json={"code": "123456"})
    assert response.status_code == 404


def test_failed_then_successful_verification(client, admin, clock, audit_events):
    _, headers = admin
    secret = client.post(PREFIX + "/mfa/enroll", headers=headers).get_json()["secret"]
    wrong = code_at(secret, clock() + 3600)
    failed = client.post(PREFIX + "/mfa/verify", headers=headers, json={"code": wrong})
    assert failed.status_code == 401 and failed.get_json() == {"status": "error", "message": "Invalid MFA code"}
    ok = client.post(PREFIX + "/mfa/verify", headers=headers, json={"code": code_at(secret, clock())})
    assert ok.status_code == 200 and ok.get_json()["enabled"] is True
    status = client.get(PREFIX + "/mfa/status", headers=headers).get_json()
    assert status["enabled"] is True and status["enabled_at"]
    actions = [event["action"] for event in audit_events]
    assert "MFA_VERIFICATION_FAILURE" in actions and "MFA_ENABLED" in actions


def test_enroll_again_while_enabled_is_conflict(client, enrolled):
    assert client.post(PREFIX + "/mfa/enroll", headers=enrolled[0]).status_code == 409


# --- enforcement at login ------------------------------------------------------

def test_login_requires_second_step_when_enabled(client, enrolled, clock):
    _, secret = enrolled
    first = client.post(PREFIX + "/login", json={"identifier": "admin", "password": PASSWORD}).get_json()
    assert first["mfa_required"] is True and "access_token" not in first
    second = client.post(PREFIX + "/login/mfa", json={"mfa_token": first["mfa_token"], "code": code_at(secret, clock())})
    assert second.status_code == 200 and second.get_json()["token_type"] == "Bearer"
    # The challenge is single-use.
    again = client.post(PREFIX + "/login/mfa", json={"mfa_token": first["mfa_token"], "code": code_at(secret, clock())})
    assert again.status_code == 401


def test_replayed_code_is_rejected(client, enrolled, clock):
    _, secret = enrolled
    code = code_at(secret, clock())
    tokens = [client.post(PREFIX + "/login", json={"identifier": "admin", "password": PASSWORD}).get_json()["mfa_token"]
              for _ in range(2)]
    assert client.post(PREFIX + "/login/mfa", json={"mfa_token": tokens[0], "code": code}).status_code == 200
    replay = client.post(PREFIX + "/login/mfa", json={"mfa_token": tokens[1], "code": code})
    assert replay.status_code == 401 and "already used" in replay.get_json()["message"]


def test_challenge_locks_after_too_many_wrong_codes(client, enrolled, clock):
    _, secret = enrolled
    token = client.post(PREFIX + "/login", json={"identifier": "admin", "password": PASSWORD}).get_json()["mfa_token"]
    wrong = code_at(secret, clock() + 3600)
    for _ in range(MAX_CHALLENGE_ATTEMPTS):
        assert client.post(PREFIX + "/login/mfa", json={"mfa_token": token, "code": wrong}).status_code == 401
    locked = client.post(PREFIX + "/login/mfa", json={"mfa_token": token, "code": code_at(secret, clock())})
    assert locked.status_code == 401 and "Too many" in locked.get_json()["message"]


def test_expired_challenge_is_rejected(client, enrolled, clock, monkeypatch):
    _, secret = enrolled
    token = client.post(PREFIX + "/login", json={"identifier": "admin", "password": PASSWORD}).get_json()["mfa_token"]
    later = mfa_module._now() + mfa_module.CHALLENGE_TTL + mfa_module.timedelta(seconds=1)
    monkeypatch.setattr(mfa_module, "_now", lambda: later)
    response = client.post(PREFIX + "/login/mfa", json={"mfa_token": token, "code": code_at(secret, clock())})
    assert response.status_code == 401 and "expired" in response.get_json()["message"]


@pytest.mark.parametrize("body, status", [(None, 400), ({"code": "123456"}, 400),
                                          ({"mfa_token": "x", "code": "12"}, 400),
                                          ({"mfa_token": "unknown", "code": "123456"}, 401)])
def test_login_mfa_input_validation(client, body, status):
    assert client.post(PREFIX + "/login/mfa", json=body).status_code == status


def test_users_without_mfa_still_log_in_in_one_step(client, regular):
    body = client.post(PREFIX + "/login", json={"identifier": "regular", "password": PASSWORD}).get_json()
    assert "access_token" in body and "mfa_required" not in body


# --- enforcement for a sensitive action ------------------------------------------

def test_delete_user_requires_enabled_mfa(client, admin, add_user):
    victim = add_user("victim")
    response = client.delete(f"{PREFIX}/{victim}", headers=admin[1])
    assert response.status_code == 403 and "Enable MFA" in response.get_json()["message"]


def test_delete_user_step_up_missing_wrong_and_valid_code(client, enrolled, clock, add_user):
    headers, secret = enrolled
    victim = add_user("victim")
    missing = client.delete(f"{PREFIX}/{victim}", headers=headers)
    assert missing.status_code == 401 and "X-MFA-Code" in missing.get_json()["message"]
    wrong = client.delete(f"{PREFIX}/{victim}", headers={**headers, "X-MFA-Code": code_at(secret, clock() + 3600)})
    assert wrong.status_code == 401
    ok = client.delete(f"{PREFIX}/{victim}", headers={**headers, "X-MFA-Code": code_at(secret, clock())})
    assert ok.status_code == 200


def test_step_up_can_be_disabled_by_configuration(make_app):
    application = make_app(MFA_ENFORCE_USER_DELETE=False)
    with application.test_request_context():
        MfaService().require_step_up({"id": 1}, None)  # does not raise


def test_disable_requires_current_code(client, enrolled, clock):
    headers, secret = enrolled
    assert client.post(PREFIX + "/mfa/disable", headers=headers, json={"code": code_at(secret, clock() + 3600)}).status_code == 401
    ok = client.post(PREFIX + "/mfa/disable", headers=headers, json={"code": code_at(secret, clock())})
    assert ok.status_code == 200
    assert client.get(PREFIX + "/mfa/status", headers=headers).get_json()["enabled"] is False


def test_real_clock_is_used_by_default():
    service = MfaService(repo=object())
    assert abs(service.clock() - time.time()) < 5
