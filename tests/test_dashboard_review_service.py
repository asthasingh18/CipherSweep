from types import SimpleNamespace

import pytest

from src.dashboard.review_service import ReviewService


class MockPipeline:

    def classify(self, message):
        return SimpleNamespace(
            scrubbed_text="Promotional message [PHONE_NUMBER]",
            classification=SimpleNamespace(
                category=SimpleNamespace(value="Spam"),
                confidence=0.96,
                reason="Promotional content",
                recommend_delete=True,
            ),
            safety_decision=SimpleNamespace(
                eligible_for_review=True,
                reason="Eligible for human review",
            ),
            redaction_count=1,
        )


def test_review_service_creates_eligible_record():
    service = ReviewService(pipeline=MockPipeline())

    records = service.process_export(
        "31/12/26, 10:00 - Demo Contact: Promotional message 9876543210"
    )

    assert len(records) == 1
    assert records[0].eligible_for_review is True
    assert records[0].status == "pending"
    assert records[0].category == "Spam"


def test_review_record_does_not_expose_sender():
    service = ReviewService(pipeline=MockPipeline())

    records = service.process_export(
        "31/12/26, 10:00 - Private Contact: Hello there"
    )

    assert "Private Contact" not in str(records[0])
    assert "Hello there" not in str(records[0])
    assert records[0].scrubbed_preview == (
        "Promotional message [PHONE_NUMBER]"
    )


def test_classification_failure_creates_blocked_record():
    class FailingPipeline:
        def classify(self, message):
            raise RuntimeError("Simulated failure")

    service = ReviewService(pipeline=FailingPipeline())

    records = service.process_export(
        "31/12/26, 10:00 - Demo Contact: Private original message"
    )

    assert len(records) == 1
    assert records[0].status == "blocked"
    assert records[0].eligible_for_review is False
    assert "Private original message" not in str(records[0])


def test_empty_export_is_rejected():
    service = ReviewService(pipeline=MockPipeline())

    with pytest.raises(ValueError):
        service.process_export("   ")
