import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class AuditBackupError(Exception):
    """Raised when an audit backup cannot be safely created or verified."""


class AuditBackupService:
    MAGIC = b"CSWB"
    VERSION = 1
    SALT_SIZE = 16
    NONCE_SIZE = 12
    KEY_SIZE = 32
    ITERATIONS = 600_000
    HEADER_SIZE = 4 + 1 + SALT_SIZE + NONCE_SIZE

    @classmethod
    def _validate_password(cls, password: str) -> bytes:
        if not isinstance(password, str) or len(password) < 12:
            raise AuditBackupError(
                "Backup password must contain at least 12 characters."
            )
        try:
            return password.encode("utf-8")
        except UnicodeEncodeError:
            raise AuditBackupError("Invalid backup password.") from None

    @classmethod
    def _derive_key(cls, password: str, salt: bytes) -> bytes:
        password_bytes = cls._validate_password(password)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=cls.KEY_SIZE,
            salt=salt,
            iterations=cls.ITERATIONS,
        )
        return kdf.derive(password_bytes)

    @staticmethod
    def _snapshot_database(database_path: str | Path) -> bytes:
        source_path = Path(database_path).expanduser().resolve()

        if not source_path.is_file():
            raise AuditBackupError("Audit database file does not exist.")

        try:
            source_uri = source_path.as_uri() + "?mode=ro"
            with closing(
                sqlite3.connect(source_uri, uri=True, timeout=10)
            ) as source:
                with closing(sqlite3.connect(":memory:")) as snapshot:
                    source.backup(snapshot)
                    database_bytes = snapshot.serialize()

            if not database_bytes:
                raise AuditBackupError("Audit database snapshot is empty.")

            return database_bytes
        except AuditBackupError:
            raise
        except (sqlite3.Error, OSError, ValueError):
            raise AuditBackupError(
                "Could not create a consistent audit database snapshot."
            ) from None

    @classmethod
    def create_backup(
        cls,
        database_path: str | Path,
        backup_path: str | Path,
        password: str,
    ) -> Path:
        password_bytes = cls._validate_password(password)
        source_path = Path(database_path).expanduser().resolve()
        destination = Path(backup_path).expanduser().resolve()

        if source_path == destination:
            raise AuditBackupError(
                "Backup destination cannot be the source database."
            )

        if destination.exists() and destination.is_dir():
            raise AuditBackupError("Backup destination must be a file path.")

        try:
            database_bytes = cls._snapshot_database(source_path)

            salt = os.urandom(cls.SALT_SIZE)
            nonce = os.urandom(cls.NONCE_SIZE)
            header = cls.MAGIC + bytes([cls.VERSION]) + salt + nonce

            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=cls.KEY_SIZE,
                salt=salt,
                iterations=cls.ITERATIONS,
            )
            key = kdf.derive(password_bytes)

            encrypted = AESGCM(key).encrypt(
                nonce,
                database_bytes,
                header,
            )
            payload = header + encrypted

            destination.parent.mkdir(parents=True, exist_ok=True)

            temp_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    dir=destination.parent,
                    prefix=".ciphersweep-",
                    suffix=".tmp",
                    delete=False,
                ) as temp_file:
                    temp_path = Path(temp_file.name)
                    temp_file.write(payload)
                    temp_file.flush()
                    os.fsync(temp_file.fileno())

                os.replace(temp_path, destination)
                temp_path = None
            finally:
                if temp_path is not None:
                    temp_path.unlink(missing_ok=True)

            return destination

        except AuditBackupError:
            raise
        except (OSError, sqlite3.Error, ValueError):
            raise AuditBackupError(
                "Could not create the encrypted audit backup."
            ) from None

    @classmethod
    def _decrypt_backup(cls, backup_path: str | Path, password: str) -> bytes:
        password_bytes = cls._validate_password(password)
        path = Path(backup_path).expanduser()

        if not path.is_file():
            raise AuditBackupError("Backup file does not exist.")

        try:
            payload = path.read_bytes()

            if len(payload) <= cls.HEADER_SIZE + 16:
                raise AuditBackupError("Backup file is invalid or incomplete.")

            header = payload[:cls.HEADER_SIZE]

            if header[:4] != cls.MAGIC:
                raise AuditBackupError("Unsupported backup format.")

            if header[4] != cls.VERSION:
                raise AuditBackupError("Unsupported backup version.")

            salt_start = 5
            salt_end = salt_start + cls.SALT_SIZE
            nonce_end = salt_end + cls.NONCE_SIZE

            salt = header[salt_start:salt_end]
            nonce = header[salt_end:nonce_end]
            ciphertext = payload[cls.HEADER_SIZE:]

            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=cls.KEY_SIZE,
                salt=salt,
                iterations=cls.ITERATIONS,
            )
            key = kdf.derive(password_bytes)

            return AESGCM(key).decrypt(nonce, ciphertext, header)

        except AuditBackupError:
            raise
        except (InvalidTag, OSError, ValueError):
            raise AuditBackupError(
                "Backup authentication failed or the backup is corrupted."
            ) from None

    @classmethod
    def verify_backup(cls, backup_path: str | Path, password: str) -> bool:
        database_bytes = cls._decrypt_backup(backup_path, password)

        try:
            with closing(sqlite3.connect(":memory:")) as connection:
                connection.deserialize(database_bytes)
                result = connection.execute(
                    "PRAGMA integrity_check"
                ).fetchone()

            if result is None or result[0] != "ok":
                raise AuditBackupError(
                    "Backup database integrity verification failed."
                )

            return True

        except AuditBackupError:
            raise
        except (sqlite3.Error, ValueError):
            raise AuditBackupError(
                "Backup does not contain a valid SQLite database."
            ) from None


    @classmethod
    def _validate_audit_database(cls, database_path: str | Path) -> bool:
        from src.audit.repository import AuditRepository

        path = Path(database_path).resolve()

        try:
            with closing(sqlite3.connect(
                path.as_uri() + "?mode=ro",
                uri=True,
                timeout=10,
            )) as connection:
                connection.row_factory = sqlite3.Row

                integrity = connection.execute(
                    "PRAGMA integrity_check"
                ).fetchone()

                if integrity is None or integrity[0] != "ok":
                    raise AuditBackupError(
                        "Restored database failed SQLite integrity validation."
                    )

                table = connection.execute("""
                    SELECT name FROM sqlite_master
                    WHERE type = 'table' AND name = 'audit_events'
                """).fetchone()

                if table is None:
                    raise AuditBackupError(
                        "Restored database has no audit_events table."
                    )

                required_columns = {
                    "sequence",
                    "event_id",
                    "schema_version",
                    "timestamp",
                    "event_type",
                    "review_reference",
                    "decision",
                    "category",
                    "confidence",
                    "eligible_for_review",
                    "previous_event_hash",
                    "event_hash",
                }

                actual_columns = {
                    row["name"]
                    for row in connection.execute(
                        "PRAGMA table_info(audit_events)"
                    ).fetchall()
                }

                if not required_columns.issubset(actual_columns):
                    raise AuditBackupError(
                        "Restored database has an incompatible audit schema."
                    )

                required_triggers = {
                    "prevent_audit_update",
                    "prevent_audit_delete",
                }

                trigger_rows = connection.execute("""
                    SELECT name, sql FROM sqlite_master
                    WHERE type = 'trigger'
                    AND tbl_name = 'audit_events'
                """).fetchall()

                actual_triggers = {
                    row["name"]: "".join(
                        (row["sql"] or "").upper().split()
                    )
                    for row in trigger_rows
                }

                expected_trigger_fragments = {
                    "prevent_audit_update": (
                        "BEFOREUPDATEONAUDIT_EVENTS",
                        "RAISE(ABORT,",
                    ),
                    "prevent_audit_delete": (
                        "BEFOREDELETEONAUDIT_EVENTS",
                        "RAISE(ABORT,",
                    ),
                }

                for trigger_name, fragments in expected_trigger_fragments.items():
                    trigger_sql = actual_triggers.get(trigger_name)

                    if trigger_sql is None or not all(
                        fragment in trigger_sql for fragment in fragments
                    ):
                        raise AuditBackupError(
                            "Restored audit database has invalid append-only protections."
                        )

                rows = connection.execute("""
                    SELECT * FROM audit_events
                    ORDER BY sequence ASC
                """).fetchall()

                previous_hash = None
                expected_sequence = 1

                for row in rows:
                    if row["sequence"] != expected_sequence:
                        raise AuditBackupError(
                            "Restored audit history has an invalid sequence."
                        )

                    if row["eligible_for_review"] not in (0, 1):
                        raise AuditBackupError(
                            "Restored audit event has an invalid eligibility value."
                        )

                    from src.audit.schemas import AuditEvent

                    try:
                        AuditEvent(
                            event_id=row["event_id"],
                            schema_version=row["schema_version"],
                            timestamp=row["timestamp"],
                            event_type=row["event_type"],
                            review_reference=row["review_reference"],
                            decision=row["decision"],
                            category=row["category"],
                            confidence=row["confidence"],
                            eligible_for_review=bool(
                                row["eligible_for_review"]
                            ),
                        )
                    except (ValueError, TypeError):
                        raise AuditBackupError(
                            "Restored audit history contains an invalid event."
                        ) from None

                    if row["previous_event_hash"] != previous_hash:
                        raise AuditBackupError(
                            "Restored audit history has a broken hash chain."
                        )

                    calculated_hash = AuditRepository._canonical_hash(
                        row,
                        previous_hash,
                    )

                    if row["event_hash"] != calculated_hash:
                        raise AuditBackupError(
                            "Restored audit history failed hash verification."
                        )

                    previous_hash = calculated_hash
                    expected_sequence += 1

            return True

        except AuditBackupError:
            raise
        except (sqlite3.Error, OSError, ValueError, TypeError, KeyError):
            raise AuditBackupError(
                "Could not validate the restored audit database."
            ) from None

    @classmethod
    def restore_backup(
        cls,
        backup_path: str | Path,
        destination_path: str | Path,
        password: str,
        *,
        overwrite: bool = False,
    ) -> Path:
        if type(overwrite) is not bool:
            raise AuditBackupError("overwrite must be a boolean.")

        backup = Path(backup_path).expanduser().resolve()
        destination = Path(destination_path).expanduser().resolve()

        if backup == destination:
            raise AuditBackupError(
                "Backup and restore destination must be different files."
            )

        if destination.exists() and destination.is_dir():
            raise AuditBackupError(
                "Restore destination must be a file path."
            )

        if destination.exists() and not overwrite:
            raise AuditBackupError(
                "Restore destination already exists. "
                "Explicit overwrite permission is required."
            )

        staging_path = None

        try:
            database_bytes = cls._decrypt_backup(backup, password)

            destination.parent.mkdir(parents=True, exist_ok=True)

            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=destination.parent,
                prefix=".ciphersweep-restore-",
                suffix=".tmp",
                delete=False,
            ) as staging_file:
                staging_path = Path(staging_file.name)
                staging_file.write(database_bytes)
                staging_file.flush()
                os.fsync(staging_file.fileno())

            cls._validate_audit_database(staging_path)

            # Recheck immediately before replacement.
            if destination.exists() and not overwrite:
                raise AuditBackupError(
                    "Restore destination appeared during recovery; "
                    "existing data was preserved."
                )

            if overwrite:
                os.replace(staging_path, destination)
            else:
                # Atomic create-if-absent: never replace a file created
                # by another process after the earlier existence check.
                os.link(staging_path, destination)
                staging_path.unlink()

            staging_path = None
            return destination

        except AuditBackupError:
            raise
        except (OSError, sqlite3.Error, ValueError):
            raise AuditBackupError(
                "Audit backup restoration failed; destination was not intentionally modified."
            ) from None
        finally:
            if staging_path is not None:
                staging_path.unlink(missing_ok=True)
