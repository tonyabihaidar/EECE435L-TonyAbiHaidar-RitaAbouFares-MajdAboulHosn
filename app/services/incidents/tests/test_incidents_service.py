"""Validation, visibility and lifecycle rules of IncidentService (unit level)."""
import pytest

from app.common.errors import ApiError
from app.services.incidents.service import NEXT_STATUS, IncidentService

ADMIN = {"id": 1, "role": "Administrator"}
ANALYST = {"id": 2, "role": "Security Analyst"}
OTHER_ANALYST = {"id": 3, "role": "Security Analyst"}
AUDITOR = {"id": 4, "role": "Auditor"}
REGULAR = {"id": 5, "role": "Regular User"}
OTHER_REGULAR = {"id": 6, "role": "Regular User"}


class Lookups:
    """Identity/assets double with a call log."""

    def __init__(self):
        self.calls = []
        self.users = {1: ADMIN, 2: {**ANALYST, "account_status": "Active"}, 3: {**OTHER_ANALYST, "account_status": "Active"},
                      5: {**REGULAR, "account_status": "Active"}, 7: {"id": 7, "role": "Security Analyst", "account_status": "Inactive"}}

    def user(self, user_id):
        self.calls.append(("user", user_id))
        return self.users.get(user_id)

    def user_exists(self, user_id):
        self.calls.append(("user_exists", user_id))
        return user_id in self.users

    def asset(self, asset_id):
        self.calls.append(("asset", asset_id))
        return {"id": asset_id} if asset_id in (1, 2) else None


@pytest.fixture
def lookups():
    return Lookups()


@pytest.fixture
def service(app, lookups):
    with app.test_request_context():
        yield IncidentService(client=lookups)


def new(service, actor=REGULAR, **changes):
    data = {"title": "Malware", "description": "EDR alert", "category": "Malware", "severity": "Critical", "asset_id": 1}
    data.update(changes)
    return service.create({k: v for k, v in data.items() if v is not None}, actor)


def test_create_defaults(service, lookups):
    incident = new(service)
    assert incident["status"] == "Open" and incident["reporter_id"] == REGULAR["id"]
    assert incident["assigned_analyst_id"] is None and incident["resolved_at"] is None
    assert incident["investigation_notes"] == []
    # The token already proves the reporter exists: no extra identity call.
    assert lookups.calls == [("asset", 1)]


@pytest.mark.parametrize("data", [None, [], "x"])
def test_create_requires_object(service, data):
    with pytest.raises(ApiError) as caught:
        service.create(data, REGULAR)
    assert caught.value.status == 400


@pytest.mark.parametrize("changes", [
    {"title": None}, {"title": "  "}, {"description": 5}, {"category": ""}, {"severity": "Severe"},
    {"severity": "high"}, {"asset_id": None}, {"asset_id": 0}, {"asset_id": "1"}, {"asset_id": True},
    {"reporter_id": -3}, {"status": "Closed"},
])
def test_create_validation_errors(service, changes):
    with pytest.raises(ApiError) as caught:
        new(service, **changes)
    assert caught.value.status == 400


def test_regular_user_cannot_report_for_someone_else(service):
    with pytest.raises(ApiError) as caught:
        new(service, reporter_id=OTHER_REGULAR["id"])
    assert caught.value.status == 403


def test_admin_may_report_for_existing_user_only(service):
    assert new(service, ADMIN, reporter_id=5)["reporter_id"] == 5
    with pytest.raises(ApiError) as caught:
        new(service, ADMIN, reporter_id=999)
    assert (caught.value.status, caught.value.message) == (404, "Reporter not found")


def test_missing_asset_is_404(service):
    with pytest.raises(ApiError) as caught:
        new(service, asset_id=77)
    assert caught.value.message == "Affected asset not found"


def test_visibility_rules(service):
    incident = new(service)
    service.assign(incident["id"], {"analyst_id": ANALYST["id"]})
    for actor in (ADMIN, AUDITOR, REGULAR, ANALYST):
        assert service.get(incident["id"], actor)["id"] == incident["id"]
    for actor in (OTHER_REGULAR, OTHER_ANALYST):
        with pytest.raises(ApiError) as caught:
            service.get(incident["id"], actor)
        assert caught.value.status == 403


@pytest.mark.parametrize("data, status", [
    ({}, 400), ({"analyst_id": 2, "extra": 1}, 400), ({"analyst_id": "2"}, 400),
    ({"analyst_id": 999}, 404), ({"analyst_id": 5}, 400), ({"analyst_id": 7}, 400),
])
def test_assign_errors(service, data, status):
    incident = new(service)
    with pytest.raises(ApiError) as caught:
        service.assign(incident["id"], data)
    assert caught.value.status == status


def test_full_lifecycle_and_resolved_timestamp(service):
    incident = new(service)
    service.assign(incident["id"], {"analyst_id": ANALYST["id"]})
    status = "Open"
    while NEXT_STATUS[status]:
        status = NEXT_STATUS[status]
        result = service.update_status(incident["id"], {"status": status}, ANALYST)
        assert result["status"] == status
        if status == "Resolved":
            assert result["resolved_at"]
    assert status == "Closed"
    with pytest.raises(ApiError, match="Invalid transition from Closed"):
        service.update_status(incident["id"], {"status": "Open"}, ADMIN)


@pytest.mark.parametrize("target", ["Mitigated", "Resolved", "Closed", "Open", "Unknown"])
def test_status_cannot_skip_or_go_back(service, target):
    incident = new(service)
    with pytest.raises(ApiError) as caught:
        service.update_status(incident["id"], {"status": target}, ADMIN)
    assert caught.value.status == 400


def test_only_assigned_analyst_updates_status_or_adds_notes(service):
    incident = new(service)
    service.assign(incident["id"], {"analyst_id": ANALYST["id"]})
    for call in (lambda a: service.update_status(incident["id"], {"status": "Under Investigation"}, a),
                 lambda a: service.add_note(incident["id"], {"content": "x"}, a)):
        with pytest.raises(ApiError) as caught:
            call(OTHER_ANALYST)
        assert caught.value.status == 403
    assert service.add_note(incident["id"], {"content": "Isolated host"}, ANALYST)["analyst_id"] == ANALYST["id"]


@pytest.mark.parametrize("data", [{}, {"content": ""}, {"content": "ok", "extra": 1}, {"text": "x"}])
def test_note_validation(service, data):
    incident = new(service)
    with pytest.raises(ApiError) as caught:
        service.add_note(incident["id"], data, ADMIN)
    assert caught.value.status == 400


def test_notes_are_returned_in_order_with_incident(service):
    incident = new(service)
    for text in ("first", "second", "third"):
        service.add_note(incident["id"], {"content": text}, ADMIN)
    detail = service.get(incident["id"], ADMIN)
    assert [n["content"] for n in detail["investigation_notes"]] == ["first", "second", "third"]


@pytest.mark.parametrize("operation", ["get", "assign", "status", "note"])
def test_missing_incident_is_404_everywhere(service, operation):
    calls = {
        "get": lambda: service.get(999, ADMIN),
        "assign": lambda: service.assign(999, {"analyst_id": 2}),
        "status": lambda: service.update_status(999, {"status": "Under Investigation"}, ADMIN),
        "note": lambda: service.add_note(999, {"content": "x"}, ADMIN),
    }
    with pytest.raises(ApiError) as caught:
        calls[operation]()
    assert caught.value.status == 404


def test_list_all_query_count_does_not_grow_with_incidents(service):
    """Profiling optimization: listing uses two queries, not one per incident."""
    for i in range(6):
        incident = new(service, title=f"Incident {i}")
        service.add_note(incident["id"], {"content": f"note {i}"}, ADMIN)
    statements = []
    service.repo.db.set_trace_callback(statements.append)
    try:
        listed = service.list_all()
    finally:
        service.repo.db.set_trace_callback(None)
    assert len([s for s in statements if s.lstrip().upper().startswith("SELECT")]) == 2
    # Same output as the per-incident detail view.
    assert listed == [service.get(i["id"], ADMIN) for i in listed]


def test_list_all_includes_notes(service):
    first, second = new(service), new(service, title="Second")
    service.add_note(second["id"], {"content": "note"}, ADMIN)
    listed = service.list_all()
    assert [i["id"] for i in listed] == [first["id"], second["id"]]
    assert [len(i["investigation_notes"]) for i in listed] == [0, 1]
