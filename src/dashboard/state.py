from dataclasses import replace

from src.dashboard.review_service import ReviewRecord


VALID_DECISIONS = {"approved", "rejected"}


def apply_decision(
    records: list[ReviewRecord],
    message_id: str,
    decision: str,
) -> list[ReviewRecord]:

    if decision not in VALID_DECISIONS:
        raise ValueError("Decision must be approved or rejected")

    updated_records = []
    found = False

    for record in records:
        if record.message_id != message_id:
            updated_records.append(record)
            continue

        found = True

        if not record.eligible_for_review:
            raise ValueError(
                "This message is not eligible for human review"
            )

        updated_records.append(
            replace(record, status=decision)
        )

    if not found:
        raise ValueError("Review record not found")

    return updated_records
