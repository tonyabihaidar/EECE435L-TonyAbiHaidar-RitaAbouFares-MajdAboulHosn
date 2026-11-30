"""Bounded history queries preserve filters, ordering and immutable records."""
import sqlite3

import pytest

from app.database.connection import get_db
from app.services.audit_logs.repository import AuditLogRepository


def test_audit_pages_are_complete_disjoint_and_filtered(service_app):
    app = service_app("audit", AUDIT_ENABLED=False)
    with app.app_context():
        db = get_db()
        db.executemany("INSERT INTO logs(user_id,action,description,timestamp,severity,related_service,event_id) VALUES(?,?,?,?,?,?,?)",
                       [(1 if i % 2 else 2, "READ", "Paging test", "2026-11-30T12:00:00.000000Z", "Information", "audit", f"test-{i}") for i in range(251)])
        db.commit()
        assert AuditLogRepository().count({"user_id": 1}) == 125
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            db.execute("UPDATE logs SET action='CHANGED' WHERE id=1")
        db.rollback()
    headers = {"Authorization": "Bearer admin"}
    client = app.test_client()
    first = client.get("/RitaAbouFares/logs/search?user_id=1&page_size=100", headers=headers).json
    second = client.get(first["next"], headers=headers).json
    assert len(first["items"]) == 100 and len(second["items"]) == 25
    assert first["pagination"]["total"] == 125 and second["next"] is None
    ids = [row["id"] for row in first["items"] + second["items"]]
    assert ids == sorted(set(ids), reverse=True)
    assert client.get("/RitaAbouFares/logs?page=1000000", headers=headers).json["items"] == []


def test_audit_ordered_actor_index_and_repository_filter_boundary(service_app):
    with service_app("audit").app_context():
        db = get_db()
        plan = " ".join(str(tuple(row)) for row in db.execute("EXPLAIN QUERY PLAN SELECT * FROM logs WHERE user_id=1 ORDER BY timestamp DESC,id DESC LIMIT 100"))
        assert "idx_logs_user_time" in plan and "TEMP B-TREE" not in plan
        with pytest.raises(ValueError, match="Unsupported audit filter"):
            AuditLogRepository().count({"untrusted": "value"})
