import pytest

from src.audit.repository import AuditRepository
from src.dashboard.audit_service import AuditReviewService
from src.dashboard.review_service import ReviewRecord


@pytest.fixture
def repository(tmp_path):
    repo = AuditRepository(tmp_path / "audit.db")
    yield repo
    repo.close()


@pytest.fixture
def review_record():
    return ReviewRecord(
        message_id="message-1",
        timestamp="2026-12-31T10:30:00",
        scrubbed_preview="Promotion [PHONE_NUMBER]",
        category="Spam",
        confidence=0.96,
        classification_reason="Promotional content",
        recommend_delete=True,
        eligible_for_review=True,
        safety_reason="Eligible for human review",
        redaction_count=1,
        status="pending",
    )


def test_approved_decision_is_persisted(repository, review_record):
    service = AuditReviewService(repository)

    updated, event_id = service.record_decision(
        [review_record],
        "message-1",
        "approved",
    )

    assert updated[0].status == "approved"

    stored = repository.get_by_id(event_id)

    assert stored is not None
    assert stored["decision"] == "approved"
    assert stored["category"] == "Spam"
    assert stored["confidence"] == 0.96
    assert repository.verify_integrity()


def test_rejected_decision_is_persisted(repository, review_record):
    service = AuditReviewService(repository)

    updated, event_id = service.record_decision(
        [review_record],
        "message-1",
        "rejected",
    )

    assert updated[0].status == "rejected"
    assert repository.get_by_id(event_id)["decision"] == "rejected"


def test_decision_does_not_store_message_content(
    repository,
    review_record,
):
    service = AuditReviewService(repository)

    _, event_id = service.record_decision(
        [review_record],
        "message-1",
        "approved",
    )

    stored = repository.get_by_id(event_id)

    assert "Promotion" not in str(stored)
    assert "[PHONE_NUMBER]" not in str(stored)
    assert "classification_reason" not in stored
    assert "sender_name" not in stored


def test_already_decided_record_cannot_be_decided_again(
    repository,
    review_record,
):
    service = AuditReviewService(repository)

    updated, _ = service.record_decision(
        [review_record],
        "message-1",
        "approved",
    )

    with pytest.raises(ValueError):
        service.record_decision(
            updated,
            "message-1",
            "rejected",
        )

    assert len(repository.list_events()) == 1


def test_invalid_decision_creates_no_audit_event(
    repository,
    review_record,
):
    service = AuditReviewService(repository)

    with pytest.raises(ValueError):
        service.record_decision(
            [review_record],
            "message-1",
            "deleted",
        )

    assert repository.list_events() == []


def test_repository_failure_does_not_update_review_state(
    review_record,
):
    class FailingRepository:
        def append(self, event):
            raise RuntimeError("Storage unavailable")

    service = AuditReviewService(FailingRepository())

    with pytest.raises(RuntimeError):
        service.record_decision(
            [review_record],
            "message-1",
            "approved",
        )

    assert review_record.status == "pending"
