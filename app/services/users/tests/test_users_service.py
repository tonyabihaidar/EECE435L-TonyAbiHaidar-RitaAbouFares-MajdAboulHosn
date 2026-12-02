"""Business rules and validation of UserService (unit level, temp database)."""
import sqlite3

import pytest

from app.common.errors import ApiError
from app.services.users.service import UserService

PASSWORD = "CorrectHorse12"  # Same password the conftest fixture users receive.

VALID = {"full_name": "Jane Doe", "username": "jane", "email": "Jane@Example.com",
         "password": "averylongpass", "department": "Finance"}


@pytest.fixture
def service(app):
    with app.test_request_context():
        yield UserService()


def payload(**changes):
    data = dict(VALID)
    data.update(changes)
    return {k: v for k, v in data.items() if v is not None}


def test_register_returns_public_profile_without_password(service):
    user = service.register(payload())
    assert user["username"] == "jane"
    assert user["email"] == "jane@example.com"  # normalized to lower case
    assert user["role"] == "Regular User" and user["account_status"] == "Active"
    assert "password_hash" not in user and "password" not in user


@pytest.mark.parametrize("data", [None, [], "text", 42])
def test_register_rejects_non_object_payload(service, data):
    with pytest.raises(ApiError) as caught:
        service.register(data)
    assert caught.value.status == 400


@pytest.mark.parametrize("missing", ["full_name", "username", "email", "password", "department"])
def test_register_requires_every_field(service, missing):
    with pytest.raises(ApiError, match=missing):
        service.register(payload(**{missing: None}))


@pytest.mark.parametrize("email", ["no-at-sign", "a@b", "a b@c.io", "@example.com"])
def test_register_rejects_invalid_email(service, email):
    with pytest.raises(ApiError, match="Invalid email"):
        service.register(payload(email=email))


@pytest.mark.parametrize("username, ok", [("ab", False), ("abc", True), ("u" * 50, True), ("u" * 51, False)])
def test_username_length_boundaries(service, username, ok):
    if ok:
        assert service.register(payload(username=username))["username"] == username
    else:
        with pytest.raises(ApiError, match="3 to 50"):
            service.register(payload(username=username))


@pytest.mark.parametrize("password, ok", [("x" * 11, False), ("x" * 12, True)])
def test_password_minimum_length_boundary(service, password, ok):
    if ok:
        assert service.register(payload(password=password))["id"] > 0
    else:
        with pytest.raises(ApiError, match="12 characters"):
            service.register(payload(password=password))


def test_anonymous_user_cannot_pick_privileged_role(service):
    with pytest.raises(ApiError) as caught:
        service.register(payload(role="Administrator"))
    assert caught.value.status == 403


def test_anonymous_user_cannot_set_account_status(service):
    with pytest.raises(ApiError) as caught:
        service.register(payload(account_status="Suspended"))
    assert caught.value.status == 403


def test_non_admin_actor_cannot_register_others(service, add_user):
    actor = {"id": add_user("analyst", role="Security Analyst"), "role": "Security Analyst"}
    with pytest.raises(ApiError) as caught:
        service.register(payload(), actor)
    assert caught.value.status == 403


def test_admin_can_register_privileged_role_but_not_unknown_role(service):
    admin = {"id": 1, "role": "Administrator"}
    assert service.register(payload(role="Auditor"), admin)["role"] == "Auditor"
    with pytest.raises(ApiError, match="Invalid role"):
        service.register(payload(username="other", email="o@example.com", role="Root"), admin)


def test_duplicate_username_is_case_insensitive_conflict(service):
    service.register(payload())
    with pytest.raises(ApiError) as caught:
        service.register(payload(username="JANE", email="second@example.com"))
    assert caught.value.status == 409


def test_login_by_username_and_by_email(service, add_user):
    add_user("bob")
    by_name = service.login({"identifier": "bob", "password": PASSWORD})
    by_mail = service.login({"identifier": "bob@example.com", "password": PASSWORD})
    assert by_name["token_type"] == "Bearer" and by_name["access_token"] != by_mail["access_token"]
    assert by_name["user"]["last_login_at"] is not None


def test_login_writes_session_and_login_time_in_one_commit(service, add_user):
    """Profiling optimization: one commit per login instead of two."""
    add_user("bob")
    statements = []
    service.repo.db.set_trace_callback(statements.append)
    try:
        result = service.login({"identifier": "bob", "password": PASSWORD})
    finally:
        service.repo.db.set_trace_callback(None)
    assert [s.strip().upper() for s in statements].count("COMMIT") == 1, statements
    assert result["user"]["last_login_at"] is not None
    assert service.repo.session_user(result["access_token"])["username"] == "bob"


def test_failed_session_write_leaves_no_open_transaction(service, add_user):
    user_id = add_user("carl")
    service.repo.start_session(user_id, "same-token", "2999-01-01T00:00:00+00:00")
    with pytest.raises(sqlite3.IntegrityError):  # duplicate token hash
        service.repo.start_session(user_id, "same-token", "2999-01-01T00:00:00+00:00")
    assert service.repo.db.in_transaction is False
    count = service.repo.db.execute("SELECT COUNT(*) FROM sessions WHERE user_id=?", (user_id,)).fetchone()[0]
    assert count == 1


@pytest.mark.parametrize("data", [{}, {"identifier": "bob"}, {"identifier": " ", "password": "x"},
                                  {"identifier": 5, "password": "x"}])
def test_login_requires_identifier_and_password(service, data):
    with pytest.raises(ApiError) as caught:
        service.login(data)
    assert caught.value.status == 400


@pytest.mark.parametrize("identifier, password", [("bob", "wrong-password"), ("ghost", PASSWORD)])
def test_login_rejects_bad_credentials_with_same_message(service, add_user, identifier, password):
    add_user("bob")
    with pytest.raises(ApiError) as caught:
        service.login({"identifier": identifier, "password": password})
    assert (caught.value.status, caught.value.message) == (401, "Invalid credentials")


@pytest.mark.parametrize("status", ["Inactive", "Suspended"])
def test_login_refuses_inactive_accounts(service, add_user, status):
    add_user("sleepy", status=status)
    with pytest.raises(ApiError) as caught:
        service.login({"identifier": "sleepy", "password": PASSWORD})
    assert caught.value.status == 403


def test_get_user_missing_and_privacy(service, add_user):
    alice, bob = add_user("alice"), add_user("bob")
    with pytest.raises(ApiError) as missing:
        service.get_user("nobody", {"id": alice, "role": "Administrator"})
    assert missing.value.status == 404
    with pytest.raises(ApiError) as private:
        service.get_user("bob", {"id": alice, "role": "Regular User"})
    assert private.value.status == 403
    assert service.get_user("bob", {"id": bob, "role": "Regular User"})["id"] == bob


def test_update_rules(service, add_user):
    admin, user = add_user("root", role="Administrator"), add_user("carol")
    admin_actor = {"id": admin, "role": "Administrator"}
    user_actor = {"id": user, "role": "Regular User"}
    assert service.update_user(user, {"department": "HR"}, user_actor)["department"] == "HR"
    cases = [
        (user, {"role": "Auditor"}, user_actor, 403),           # privilege escalation
        (admin, {"full_name": "X"}, user_actor, 403),           # someone else's profile
        (user, {}, admin_actor, 400),                           # empty change set
        (user, {"password_hash": "x"}, admin_actor, 400),       # non-updatable field
        (user, {"role": "Root"}, admin_actor, 400),             # invalid role
        (user, {"account_status": "Gone"}, admin_actor, 400),   # invalid status
        (admin, {"role": "Auditor"}, admin_actor, 400),         # admin demoting self
        (user, {"email": "bad"}, admin_actor, 400),             # invalid email
        (9999, {"full_name": "X"}, admin_actor, 404),           # missing user
        (user, {"email": "root@example.com"}, admin_actor, 409),  # duplicate email
    ]
    for target, changes, actor, status in cases:
        with pytest.raises(ApiError) as caught:
            service.update_user(target, changes, actor)
        assert caught.value.status == status, (changes, caught.value.message)


def test_delete_rules(service, add_user):
    admin, user = add_user("root", role="Administrator"), add_user("dave")
    actor = {"id": admin, "role": "Administrator"}
    with pytest.raises(ApiError) as own:
        service.delete_user(admin, actor)
    assert own.value.status == 400
    with pytest.raises(ApiError) as missing:
        service.delete_user(9999, actor)
    assert missing.value.status == 404
    service.delete_user(user, actor)
    assert service.repo.get_by_id(user) is None
