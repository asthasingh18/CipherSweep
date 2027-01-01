from dataclasses import replace

import pytest

from src.dashboard.review_service import ReviewRecord
from src.dashboard.state import apply_decision


@pytest.fixture
def eligible_record():
    return ReviewRecord(
        message_id="message-1",
        timestamp="2026-12-31T10:30:00",
        scrubbed_preview="Your delivery is [PHONE_NUMBER]",
        category="Spam",
        confidence=0.96,
        classification_reason="Promotional content",
        recommend_delete=True,
        eligible_for_review=True,
        safety_reason="Eligible for human review",
        redaction_count=1,
        status="pending",
    )


def test_eligible_message_can_be_approved(eligible_record):
    updated = apply_decision(
        [eligible_record], "message-1", "approved"
    )

    assert updated[0].status == "approved"
    assert eligible_record.status == "pending"


def test_eligible_message_can_be_rejected(eligible_record):
    updated = apply_decision(
        [eligible_record], "message-1", "rejected"
    )

    assert updated[0].status == "rejected"


def test_protected_message_cannot_be_approved(eligible_record):
    protected = replace(
        eligible_record,
        eligible_for_review=False,
        status="protected",
    )

    with pytest.raises(ValueError):
        apply_decision([protected], "message-1", "approved")


def test_invalid_decision_is_rejected(eligible_record):
    with pytest.raises(ValueError):
        apply_decision([eligible_record], "message-1", "deleted")


def test_unknown_message_id_is_rejected(eligible_record):
    with pytest.raises(ValueError):
        apply_decision([eligible_record], "unknown", "approved")


def test_decision_does_not_modify_other_records(eligible_record):
    second = replace(
        eligible_record,
        message_id="message-2",
    )

    updated = apply_decision(
        [eligible_record, second], "message-1", "approved"
    )

    assert updated[0].status == "approved"
    assert updated[1].status == "pending"
