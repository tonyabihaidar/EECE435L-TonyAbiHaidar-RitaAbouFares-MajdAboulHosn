"""Validation and business rules of AssetService (unit level, temp database)."""
import pytest

from app.common.errors import ApiError
from app.database.connection import get_db
from app.services.assets.service import AssetService


class FakeOwners:
    """Owner lookup double: only the given user ids exist."""

    def __init__(self, ids):
        self.ids = set(ids)

    def user_exists(self, user_id):
        return user_id in self.ids


@pytest.fixture
def service(app):
    with app.test_request_context():
        yield AssetService(users=FakeOwners({1, 2}), cache=None)


def test_create_normalizes_and_defaults(service, asset_payload):
    asset = service.create(asset_payload(ip_address="2001:0db8:0000:0000:0000:0000:0000:0001", name="  db-01 "))
    assert asset["ip_address"] == "2001:db8::1"
    assert asset["name"] == "db-01"
    assert asset["status"] == "Active"


def test_optional_fields_may_be_omitted(service, asset_payload):
    asset = service.create(asset_payload(operating_system=None, location=None))
    assert asset["operating_system"] is None and asset["location"] is None


@pytest.mark.parametrize("data", [None, [], "asset", 7])
def test_payload_must_be_an_object(service, data):
    with pytest.raises(ApiError) as caught:
        service.create(data)
    assert caught.value.status == 400


def test_missing_required_fields_are_listed(service):
    with pytest.raises(ApiError) as caught:
        service.create({"name": "x"})
    assert "asset_type" in caught.value.message and "owner_id" in caught.value.message


def test_unknown_fields_are_rejected(service, asset_payload):
    with pytest.raises(ApiError, match="Unknown"):
        service.create(asset_payload(serial="X1"))


@pytest.mark.parametrize("field, value", [
    ("ip_address", "999.1.1.1"), ("ip_address", "10.0.0"), ("ip_address", ""),
    ("asset_type", "Toaster"), ("criticality", "Extreme"), ("status", "Retired"),
    ("name", "   "), ("department", 12),
])
def test_invalid_values_are_400(service, asset_payload, field, value):
    with pytest.raises(ApiError) as caught:
        service.create(asset_payload(**{field: value}))
    assert caught.value.status == 400


@pytest.mark.parametrize("owner", [0, -1, "1", 1.0, True, None])
def test_owner_id_must_be_positive_integer(service, asset_payload, owner):
    data = asset_payload()
    data["owner_id"] = owner
    with pytest.raises(ApiError) as caught:
        service.create(data)
    assert caught.value.status == 400


def test_unknown_owner_is_404(service, asset_payload):
    with pytest.raises(ApiError) as caught:
        service.create(asset_payload(owner_id=99))
    assert (caught.value.status, caught.value.message) == (404, "Asset owner not found")


def test_fast_row_conversion_matches_the_model(service, asset_payload):
    """Profiling optimization: as_dict must equal the dataclass conversion."""
    from app.services.assets.models import Asset
    service.create(asset_payload())
    row = service.repo.get(1)
    assert AssetService.as_dict(row) == Asset.from_row(row).to_dict()
    assert list(AssetService.as_dict(row)) == list(Asset.__dataclass_fields__)


def test_extra_columns_are_never_exposed(service):
    row = service.repo.db.execute("SELECT 1 AS id, 'n' AS name, 'Server' AS asset_type, '10.0.0.1' AS ip_address,"
                                  " NULL AS operating_system, 'IT' AS department, 1 AS owner_id, NULL AS location,"
                                  " 'Low' AS criticality, 'Active' AS status, 'secret' AS internal_note").fetchone()
    assert "internal_note" not in AssetService.as_dict(row)


def test_get_missing_asset_is_404(service):
    with pytest.raises(ApiError) as caught:
        service.get(12345)
    assert caught.value.status == 404


def test_update_rules(service, asset_payload):
    asset = service.create(asset_payload())
    assert service.update(asset["id"], {"criticality": "Critical", "owner_id": 2})["criticality"] == "Critical"
    for changes in ({}, {"ip_address": "10.0.0.1"}, {"status": "Gone"}, {"name": ""}):
        with pytest.raises(ApiError) as caught:
            service.update(asset["id"], changes)
        assert caught.value.status == 400, changes
    with pytest.raises(ApiError) as missing:
        service.update(999, {"name": "x"})
    assert missing.value.status == 404


def test_delete_referenced_asset_is_conflict(service, asset_payload):
    asset = service.create(asset_payload())
    db = get_db()
    db.execute("INSERT INTO incidents(title, description, category, severity, reporter_id, asset_id)"
               " VALUES('t','d','c','Low',1,?)", (asset["id"],))
    db.commit()
    with pytest.raises(ApiError) as caught:
        service.delete(asset["id"])
    assert caught.value.status == 409


def test_delete_then_get_is_404(service, asset_payload):
    asset = service.create(asset_payload())
    service.delete(asset["id"])
    with pytest.raises(ApiError):
        service.get(asset["id"])


def test_search_filters(service, asset_payload):
    service.create(asset_payload(name="Web-Prod", criticality="High", department="IT"))
    service.create(asset_payload(name="db-prod", criticality="Low", department="Finance", ip_address="10.0.0.11"))
    assert [a["name"] for a in service.search({"name": "PROD"})] == ["Web-Prod", "db-prod"]
    assert [a["name"] for a in service.search({"criticality": "Low"})] == ["db-prod"]
    assert service.search({"department": "HR"}) == []
    assert len(service.search({"ip_address": "10.0.0.11"})) == 1


@pytest.mark.parametrize("params", [{"owner_id": "1"}, {"criticality": "Huge"}, {"ip_address": "nope"}, {"name": " "}])
def test_search_rejects_bad_parameters(service, params):
    with pytest.raises(ApiError) as caught:
        service.search(params)
    assert caught.value.status == 400
