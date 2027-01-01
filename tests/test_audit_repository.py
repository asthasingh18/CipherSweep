import sqlite3
from uuid import uuid4

import pytest

from src.audit.repository import (
    AuditRepository,
    AuditRepositoryError,
)
from src.audit.schemas import AuditEvent
from src.classification.categories import MessageCategory


@pytest.fixture
def repository(tmp_path):
    return AuditRepository(tmp_path / "audit.db")


@pytest.fixture
def audit_event():
    return AuditEvent(
        decision="approved",
        category=MessageCategory.SPAM,
        confidence=0.95,
        eligible_for_review=True,
    )


def test_append_and_retrieve_event(repository, audit_event):
    event_id = repository.append(audit_event)

    stored = repository.get_by_id(event_id)

    assert stored is not None
    assert stored["event_id"] == str(event_id)
    assert stored["decision"] == "approved"
    assert stored["category"] == "Spam"
    assert stored["eligible_for_review"] == 1


def test_event_persists_across_repository_instances(
    tmp_path,
    audit_event,
):
    database = tmp_path / "audit.db"

    first_repository = AuditRepository(database)
    event_id = first_repository.append(audit_event)

    second_repository = AuditRepository(database)

    stored = second_repository.get_by_id(event_id)

    assert stored is not None
    assert stored["event_id"] == str(event_id)


def test_duplicate_event_id_is_rejected(repository, audit_event):
    repository.append(audit_event)

    with pytest.raises(AuditRepositoryError):
        repository.append(audit_event)


def test_list_events_returns_persisted_events(repository):
    first = AuditEvent(
        decision="approved",
        category=MessageCategory.SPAM,
        confidence=0.95,
        eligible_for_review=True,
    )

    second = AuditEvent(
        decision="rejected",
        category=MessageCategory.SOCIAL_NOISE,
        confidence=0.90,
        eligible_for_review=True,
    )

    repository.append(first)
    repository.append(second)

    events = repository.list_events()

    assert len(events) == 2
    assert {event["event_id"] for event in events} == {
        str(first.event_id),
        str(second.event_id),
    }


def test_missing_event_returns_none(repository):
    assert repository.get_by_id(uuid4()) is None


def test_invalid_event_type_is_rejected(repository):
    with pytest.raises(TypeError):
        repository.append({"decision": "approved"})


def test_database_constraints_reject_invalid_decision(repository):
    with pytest.raises(sqlite3.IntegrityError):
        with repository._connection() as connection:
            connection.execute("""
                INSERT INTO audit_events (
                    event_id, schema_version, timestamp,
                    event_type, review_reference, decision,
                    category, confidence, eligible_for_review
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                str(uuid4()),
                1,
                "2027-01-02T00:00:00+00:00",
                "review_decision",
                str(uuid4()),
                "deleted",
                "Spam",
                0.95,
                1,
            ))

def test_update_is_blocked_by_database_trigger(repository, audit_event):
    repository.append(audit_event)

    with pytest.raises(sqlite3.IntegrityError):
        with repository._connection() as connection:
            connection.execute(
                "UPDATE audit_events SET decision = 'rejected' WHERE event_id = ?",
                (str(audit_event.event_id),),
            )


def test_delete_is_blocked_by_database_trigger(repository, audit_event):
    repository.append(audit_event)

    with pytest.raises(sqlite3.IntegrityError):
        with repository._connection() as connection:
            connection.execute(
                "DELETE FROM audit_events WHERE event_id = ?",
                (str(audit_event.event_id),),
            )


def test_in_memory_database_persists_between_operations():
    repository = AuditRepository(":memory:")

    try:
        event = AuditEvent(
            decision="approved",
            category=MessageCategory.SPAM,
            confidence=0.95,
            eligible_for_review=True,
        )

        repository.append(event)

        assert repository.get_by_id(event.event_id) is not None
        assert len(repository.list_events()) == 1
    finally:
        repository.close()
