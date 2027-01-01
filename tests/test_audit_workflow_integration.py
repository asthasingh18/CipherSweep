from src.audit.backup import AuditBackupService
from src.audit.repository import AuditRepository
from src.dashboard.audit_service import AuditReviewService
from src.dashboard.review_service import ReviewRecord


def test_dashboard_decision_backup_and_restore(tmp_path):
    database_path = tmp_path / "audit.db"
    backup_path = tmp_path / "audit_backup.cswb"
    restored_path = tmp_path / "restored_audit.db"
    password = "CipherSweep-Secure-2027!"

    record = ReviewRecord(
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

    repository = AuditRepository(database_path)

    try:
        review_service = AuditReviewService(repository)

        updated_records, event_id = review_service.record_decision(
            [record],
            "message-1",
            "approved",
        )

        assert updated_records[0].status == "approved"
        assert repository.verify_integrity()

        stored_event = repository.get_by_id(event_id)
        assert stored_event is not None
        assert stored_event["decision"] == "approved"

        assert AuditBackupService.create_backup(
            database_path,
            backup_path,
            password,
        ) == backup_path

        assert AuditBackupService.verify_backup(
            backup_path,
            password,
        ) is True

        assert AuditBackupService.restore_backup(
            backup_path,
            restored_path,
            password,
        ) == restored_path

    finally:
        repository.close()

    restored_repository = AuditRepository(restored_path)

    try:
        assert restored_repository.verify_integrity()

        restored_events = restored_repository.list_events()

        assert len(restored_events) == 1
        assert restored_events[0]["event_id"] == str(event_id)
        assert restored_events[0]["decision"] == "approved"
        assert restored_events[0]["category"] == "Spam"

        assert "Promotion" not in str(restored_events)
        assert "[PHONE_NUMBER]" not in str(restored_events)

    finally:
        restored_repository.close()
