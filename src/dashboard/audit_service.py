from uuid import uuid4

from src.audit.repository import AuditRepository
from src.audit.schemas import AuditEvent
from src.classification.categories import MessageCategory
from src.dashboard.review_service import ReviewRecord
from src.dashboard.state import apply_decision


class AuditReviewService:

    def __init__(self, repository: AuditRepository):
        self.repository = repository

    def record_decision(
        self,
        records: list[ReviewRecord],
        message_id: str,
        decision: str,
    ) -> tuple[list[ReviewRecord], object]:

        record = next(
            (item for item in records if item.message_id == message_id),
            None,
        )

        if record is None:
            raise ValueError("Review record not found")

        if record.status != "pending":
            raise ValueError("Only pending records can be decided")

        if not record.eligible_for_review:
            raise ValueError("Protected records cannot be decided")

        updated_records = apply_decision(
            records,
            message_id,
            decision,
        )

        event = AuditEvent(
            review_reference=uuid4(),
            decision=decision,
            category=MessageCategory(record.category),
            confidence=record.confidence,
            eligible_for_review=record.eligible_for_review,
        )

        event_id = self.repository.append(event)

        return updated_records, event_id
