"""Rate limiting of login, MFA login and register."""
import pytest

from app.services.users.rate_limit import SlidingWindowLimiter, parse_limit

PREFIX = "/TonyAbiHaidar/users"


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.mark.parametrize("text, expected", [("5/60", (5, 60)), (" 10 / 1 ", (10, 1)), ("1/86400", (1, 86400))])
def test_parse_valid_limits(text, expected):
    assert parse_limit(text) == expected


@pytest.mark.parametrize("text", ["", "five/60", "5", "5/", "/60", "0/60", "5/0", "-1/60", "5/60/1", None, 5])
def test_parse_rejects_invalid_limits(text):
    with pytest.raises(ValueError):
        parse_limit(text)


def test_limiter_allows_exactly_the_limit_then_rejects():
    clock = FakeClock()
    limiter = SlidingWindowLimiter(3, 60, clock=clock)
    assert [limiter.hit("ip")[:2] for _ in range(3)] == [(True, 2), (True, 1), (True, 0)]
    allowed, remaining, retry_after = limiter.hit("ip")
    assert (allowed, remaining, retry_after) == (False, 0, 60)


def test_window_slides_and_retry_after_counts_down():
    clock = FakeClock()
    limiter = SlidingWindowLimiter(2, 60, clock=clock)
    limiter.hit("ip")
    clock.now += 20
    limiter.hit("ip")
    clock.now += 15
    assert limiter.hit("ip") == (False, 0, 25)   # oldest hit expires in 25 s
    clock.now += 25
    assert limiter.hit("ip")[0] is True          # first hit left the window
    assert limiter.hit("ip")[0] is False         # second one is still inside


def test_keys_are_independent_and_rejections_do_not_extend_the_window():
    clock = FakeClock()
    limiter = SlidingWindowLimiter(1, 10, clock=clock)
    assert limiter.hit("a")[0] and limiter.hit("b")[0]
    for _ in range(5):
        assert limiter.hit("a")[0] is False
    clock.now += 10
    assert limiter.hit("a")[0] is True


def test_tracked_clients_are_bounded():
    limiter = SlidingWindowLimiter(1, 60, clock=FakeClock(), max_keys=3)
    for key in "abcd":
        limiter.hit(key)
    assert list(limiter._hits) == ["b", "c", "d"]


@pytest.fixture
def limited_client(make_app):
    application = make_app(RATE_LIMIT_ENABLED=True, LOGIN_RATE_LIMIT="3/60", REGISTER_RATE_LIMIT="2/60")
    return application.test_client()


def test_login_returns_429_with_retry_after(limited_client, audit_events):
    statuses = []
    for _ in range(5):
        response = limited_client.post(PREFIX + "/login", json={"identifier": "ghost", "password": "wrong-password"})
        statuses.append(response.status_code)
    assert statuses == [401, 401, 401, 429, 429]
    assert response.get_json()["status"] == "error" and "retry after" in response.get_json()["message"]
    assert 1 <= int(response.headers["Retry-After"]) <= 60
    assert response.headers["X-RateLimit-Remaining"] == "0"
    assert "RATE_LIMIT_EXCEEDED" in [event["action"] for event in audit_events]


def test_allowed_requests_report_remaining_quota(limited_client):
    remaining = [limited_client.post(PREFIX + "/login", json={}).headers["X-RateLimit-Remaining"] for _ in range(3)]
    assert remaining == ["2", "1", "0"]


def test_register_has_its_own_limit(limited_client):
    def register(i):
        return limited_client.post(PREFIX + "/register", json={
            "full_name": "N", "username": f"user{i}", "email": f"user{i}@example.com",
            "password": "averylongpass", "department": "IT"}).status_code
    assert [register(i) for i in range(3)] == [201, 201, 429]
    # Login quota is untouched by register traffic.
    assert limited_client.post(PREFIX + "/login", json={}).status_code == 400


def test_mfa_login_is_limited_too(limited_client):
    statuses = [limited_client.post(PREFIX + "/login/mfa", json={"mfa_token": "x", "code": "123456"}).status_code
                for _ in range(4)]
    assert statuses == [401, 401, 401, 429]


def test_different_clients_have_separate_quotas(limited_client):
    for _ in range(3):
        limited_client.post(PREFIX + "/login", json={})
    assert limited_client.post(PREFIX + "/login", json={}).status_code == 429
    other = limited_client.post(PREFIX + "/login", json={}, environ_base={"REMOTE_ADDR": "10.1.2.3"})
    assert other.status_code == 400


def test_other_endpoints_are_not_limited(make_app, add_user):
    client = make_app(RATE_LIMIT_ENABLED=True, LOGIN_RATE_LIMIT="1/60").test_client()
    for _ in range(5):
        assert client.get(PREFIX).status_code == 401
        assert "X-RateLimit-Limit" not in client.get(PREFIX).headers


def test_rate_limiting_can_be_disabled(make_app):
    client = make_app(RATE_LIMIT_ENABLED=False, LOGIN_RATE_LIMIT="1/60").test_client()
    assert {client.post(PREFIX + "/login", json={}).status_code for _ in range(5)} == {400}


def test_invalid_configuration_fails_at_startup(make_app):
    with pytest.raises(ValueError):
        make_app(LOGIN_RATE_LIMIT="lots")
