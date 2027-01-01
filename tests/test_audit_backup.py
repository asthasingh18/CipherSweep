import os
import sqlite3

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from src.audit.backup import AuditBackupError, AuditBackupService


PASSWORD = "CipherSweep-Test-Password-2027"


@pytest.fixture
def audit_database(tmp_path):
    database_path = tmp_path / "audit.db"

    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "CREATE TABLE audit_events (event_id TEXT PRIMARY KEY, decision TEXT)"
        )
        connection.execute(
            "INSERT INTO audit_events VALUES (?, ?)",
            ("event-001", "approved"),
        )

    return database_path


def test_create_and_verify_encrypted_backup(audit_database, tmp_path):
    backup_path = tmp_path / "audit.cswbak"

    result = AuditBackupService.create_backup(
        audit_database,
        backup_path,
        PASSWORD,
    )

    assert result == backup_path
    assert backup_path.is_file()
    assert AuditBackupService.verify_backup(backup_path, PASSWORD) is True


def test_backup_does_not_contain_plaintext_database_content(
    audit_database, tmp_path
):
    backup_path = tmp_path / "audit.cswbak"

    AuditBackupService.create_backup(
        audit_database,
        backup_path,
        PASSWORD,
    )

    encrypted_data = backup_path.read_bytes()

    assert b"event-001" not in encrypted_data
    assert b"approved" not in encrypted_data
    assert encrypted_data.startswith(b"CSWB")


def test_wrong_password_is_rejected(audit_database, tmp_path):
    backup_path = tmp_path / "audit.cswbak"

    AuditBackupService.create_backup(
        audit_database,
        backup_path,
        PASSWORD,
    )

    with pytest.raises(AuditBackupError):
        AuditBackupService.verify_backup(
            backup_path,
            "Wrong-Password-2027",
        )


def test_modified_backup_is_rejected(audit_database, tmp_path):
    backup_path = tmp_path / "audit.cswbak"

    AuditBackupService.create_backup(
        audit_database,
        backup_path,
        PASSWORD,
    )

    data = bytearray(backup_path.read_bytes())
    data[-1] ^= 0x01
    backup_path.write_bytes(data)

    with pytest.raises(AuditBackupError):
        AuditBackupService.verify_backup(backup_path, PASSWORD)


def test_missing_backup_is_rejected(tmp_path):
    with pytest.raises(AuditBackupError):
        AuditBackupService.verify_backup(
            tmp_path / "missing.cswbak",
            PASSWORD,
        )


def test_missing_source_database_is_rejected(tmp_path):
    with pytest.raises(AuditBackupError):
        AuditBackupService.create_backup(
            tmp_path / "missing.db",
            tmp_path / "backup.cswbak",
            PASSWORD,
        )


def test_short_password_is_rejected(audit_database, tmp_path):
    with pytest.raises(AuditBackupError):
        AuditBackupService.create_backup(
            audit_database,
            tmp_path / "backup.cswbak",
            "short",
        )


def test_invalid_sqlite_payload_is_rejected(tmp_path):
    salt = os.urandom(AuditBackupService.SALT_SIZE)
    nonce = os.urandom(AuditBackupService.NONCE_SIZE)
    header = (
        AuditBackupService.MAGIC
        + bytes([AuditBackupService.VERSION])
        + salt
        + nonce
    )

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=AuditBackupService.KEY_SIZE,
        salt=salt,
        iterations=AuditBackupService.ITERATIONS,
    )
    key = kdf.derive(PASSWORD.encode("utf-8"))

    ciphertext = AESGCM(key).encrypt(
        nonce,
        b"this is not a SQLite database",
        header,
    )

    backup_path = tmp_path / "invalid.cswbak"
    backup_path.write_bytes(header + ciphertext)

    with pytest.raises(AuditBackupError):
        AuditBackupService.verify_backup(backup_path, PASSWORD)


def test_each_backup_uses_a_fresh_salt_and_nonce(audit_database, tmp_path):
    first = tmp_path / "first.cswbak"
    second = tmp_path / "second.cswbak"

    AuditBackupService.create_backup(audit_database, first, PASSWORD)
    AuditBackupService.create_backup(audit_database, second, PASSWORD)

    first_data = first.read_bytes()
    second_data = second.read_bytes()

    assert first_data[5:33] != second_data[5:33]


@pytest.fixture
def real_audit_database(tmp_path):
    from src.audit.repository import AuditRepository
    from src.audit.schemas import AuditEvent
    from src.classification.categories import MessageCategory

    database_path = tmp_path / "real-audit.db"
    repository = AuditRepository(database_path)

    repository.append(
        AuditEvent(
            decision="approved",
            category=MessageCategory.SPAM,
            confidence=0.95,
            eligible_for_review=True,
        )
    )
    repository.append(
        AuditEvent(
            decision="rejected",
            category=MessageCategory.SOCIAL_NOISE,
            confidence=0.91,
            eligible_for_review=True,
        )
    )

    assert repository.verify_integrity() is True
    repository.close()

    return database_path


def test_restore_backup_successfully_restores_audit_history(
    real_audit_database,
    tmp_path,
):
    from src.audit.repository import AuditRepository

    backup_path = tmp_path / "audit.cswbak"
    restored_path = tmp_path / "restored" / "audit.db"

    AuditBackupService.create_backup(
        real_audit_database,
        backup_path,
        PASSWORD,
    )

    result = AuditBackupService.restore_backup(
        backup_path,
        restored_path,
        PASSWORD,
    )

    assert result == restored_path
    assert restored_path.is_file()

    repository = AuditRepository(restored_path)
    try:
        assert repository.verify_integrity() is True
        assert len(repository.list_events()) == 2
    finally:
        repository.close()


def test_restore_rejects_wrong_password(
    real_audit_database,
    tmp_path,
):
    backup_path = tmp_path / "audit.cswbak"
    destination = tmp_path / "restored.db"

    AuditBackupService.create_backup(
        real_audit_database,
        backup_path,
        PASSWORD,
    )

    with pytest.raises(AuditBackupError):
        AuditBackupService.restore_backup(
            backup_path,
            destination,
            "Wrong-Password-2027",
        )

    assert not destination.exists()


def test_restore_rejects_database_with_broken_hash_chain(
    real_audit_database,
    tmp_path,
):
    backup_path = tmp_path / "tampered.cswbak"
    destination = tmp_path / "restored.db"

    with sqlite3.connect(real_audit_database) as connection:
        connection.execute("DROP TRIGGER prevent_audit_update")
        connection.execute("""
            UPDATE audit_events
            SET decision = 'rejected'
            WHERE sequence = 1
        """)
        connection.execute("""
            CREATE TRIGGER prevent_audit_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Audit events are append-only'
                );
            END
        """)

    AuditBackupService.create_backup(
        real_audit_database,
        backup_path,
        PASSWORD,
    )

    with pytest.raises(AuditBackupError):
        AuditBackupService.restore_backup(
            backup_path,
            destination,
            PASSWORD,
        )

    assert not destination.exists()


def test_restore_rejects_database_without_audit_schema(
    audit_database,
    tmp_path,
):
    backup_path = tmp_path / "incompatible.cswbak"
    destination = tmp_path / "restored.db"

    AuditBackupService.create_backup(
        audit_database,
        backup_path,
        PASSWORD,
    )

    with pytest.raises(AuditBackupError):
        AuditBackupService.restore_backup(
            backup_path,
            destination,
            PASSWORD,
        )

    assert not destination.exists()


def test_restore_does_not_overwrite_existing_destination_by_default(
    real_audit_database,
    tmp_path,
):
    backup_path = tmp_path / "audit.cswbak"
    destination = tmp_path / "existing.db"
    original_content = b"existing database must remain untouched"

    destination.write_bytes(original_content)

    AuditBackupService.create_backup(
        real_audit_database,
        backup_path,
        PASSWORD,
    )

    with pytest.raises(AuditBackupError):
        AuditBackupService.restore_backup(
            backup_path,
            destination,
            PASSWORD,
        )

    assert destination.read_bytes() == original_content


def test_failed_overwrite_preserves_existing_destination(
    real_audit_database,
    tmp_path,
):
    backup_path = tmp_path / "tampered.cswbak"
    destination = tmp_path / "existing.db"
    original_content = b"preserve this existing file"

    destination.write_bytes(original_content)

    with sqlite3.connect(real_audit_database) as connection:
        connection.execute("DROP TRIGGER prevent_audit_update")
        connection.execute("""
            UPDATE audit_events
            SET decision = 'rejected'
            WHERE sequence = 1
        """)
        connection.execute("""
            CREATE TRIGGER prevent_audit_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Audit events are append-only'
                );
            END
        """)

    AuditBackupService.create_backup(
        real_audit_database,
        backup_path,
        PASSWORD,
    )

    with pytest.raises(AuditBackupError):
        AuditBackupService.restore_backup(
            backup_path,
            destination,
            PASSWORD,
            overwrite=True,
        )

    assert destination.read_bytes() == original_content


def test_restore_requires_boolean_overwrite(
    real_audit_database,
    tmp_path,
):
    backup_path = tmp_path / "audit.cswbak"
    destination = tmp_path / "restored.db"

    AuditBackupService.create_backup(
        real_audit_database,
        backup_path,
        PASSWORD,
    )

    with pytest.raises(AuditBackupError):
        AuditBackupService.restore_backup(
            backup_path,
            destination,
            PASSWORD,
            overwrite=1,
        )

    assert not destination.exists()


def test_restore_rejects_backup_as_destination(
    real_audit_database,
    tmp_path,
):
    backup_path = tmp_path / "audit.cswbak"

    AuditBackupService.create_backup(
        real_audit_database,
        backup_path,
        PASSWORD,
    )

    original_backup = backup_path.read_bytes()

    with pytest.raises(AuditBackupError):
        AuditBackupService.restore_backup(
            backup_path,
            backup_path,
            PASSWORD,
        )

    assert backup_path.read_bytes() == original_backup
