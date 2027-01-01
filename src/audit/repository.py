import hashlib
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from uuid import UUID, uuid4

from src.audit.schemas import AuditEvent


class AuditRepositoryError(Exception):
    pass


class AuditRepository:

    def __init__(self, database_path: str | Path):
        self.database_path = str(database_path)
        self._uri = False
        self._keeper = None

        if self.database_path == ":memory:":
            self.database_path = (
                f"file:ciphersweep_audit_{uuid4().hex}"
                "?mode=memory&cache=shared"
            )
            self._uri = True
            self._keeper = sqlite3.connect(
                self.database_path,
                uri=True,
                timeout=10,
            )
        else:
            Path(self.database_path).parent.mkdir(
                parents=True,
                exist_ok=True,
            )

        self._initialize_database()

    def _connect(self):
        connection = sqlite3.connect(
            self.database_path,
            timeout=10,
            uri=self._uri,
        )
        connection.row_factory = sqlite3.Row
        return connection

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def close(self):
        if self._keeper is not None:
            self._keeper.close()
            self._keeper = None

    @staticmethod
    def _canonical_hash(row: sqlite3.Row, previous_hash: str | None) -> str:
        payload = {
            "sequence": row["sequence"],
            "event_id": row["event_id"],
            "schema_version": row["schema_version"],
            "timestamp": row["timestamp"],
            "event_type": row["event_type"],
            "review_reference": row["review_reference"],
            "decision": row["decision"],
            "category": row["category"],
            "confidence": row["confidence"],
            "eligible_for_review": row["eligible_for_review"],
            "previous_event_hash": previous_hash,
        }

        canonical_data = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

        return hashlib.sha256(canonical_data).hexdigest()

    def _initialize_database(self):
        try:
            with self._connection() as connection:
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS audit_events (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id TEXT NOT NULL UNIQUE,
                        schema_version INTEGER NOT NULL,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        review_reference TEXT NOT NULL,
                        decision TEXT NOT NULL
                            CHECK (decision IN ('approved', 'rejected')),
                        category TEXT NOT NULL,
                        confidence REAL NOT NULL
                            CHECK (confidence >= 0 AND confidence <= 1),
                        eligible_for_review INTEGER NOT NULL
                            CHECK (eligible_for_review IN (0, 1)),
                        previous_event_hash TEXT,
                        event_hash TEXT,
                        CHECK (
                            decision != 'approved'
                            OR eligible_for_review = 1
                        )
                    )
                """)

                columns = {
                    row["name"]
                    for row in connection.execute(
                        "PRAGMA table_info(audit_events)"
                    ).fetchall()
                }

                # Add hash-chain columns to an existing legacy database.
                if "sequence" not in columns:
                    connection.execute(
                        "ALTER TABLE audit_events ADD COLUMN sequence INTEGER"
                    )
                    connection.execute(
                        "UPDATE audit_events SET sequence = rowid"
                    )

                if "previous_event_hash" not in columns:
                    connection.execute(
                        "ALTER TABLE audit_events "
                        "ADD COLUMN previous_event_hash TEXT"
                    )

                if "event_hash" not in columns:
                    connection.execute(
                        "ALTER TABLE audit_events ADD COLUMN event_hash TEXT"
                    )

                connection.execute("""
                    CREATE UNIQUE INDEX IF NOT EXISTS
                    idx_audit_events_sequence
                    ON audit_events(sequence)
                """)

                # Backfill legacy records once, before restoring append-only
                # update protection.
                connection.execute(
                    "DROP TRIGGER IF EXISTS prevent_audit_update"
                )

                rows = connection.execute("""
                    SELECT * FROM audit_events
                    ORDER BY sequence ASC
                """).fetchall()

                if rows:
                    missing_hashes = [
                        row for row in rows if row["event_hash"] is None
                    ]

                    if missing_hashes and len(missing_hashes) != len(rows):
                        raise AuditRepositoryError(
                            "Audit history contains an incomplete hash chain"
                        )

                    if missing_hashes:
                        previous_hash = None

                        for row in rows:
                            event_hash = self._canonical_hash(
                                row,
                                previous_hash,
                            )

                            connection.execute("""
                                UPDATE audit_events
                                SET previous_event_hash = ?,
                                    event_hash = ?
                                WHERE event_id = ?
                            """, (
                                previous_hash,
                                event_hash,
                                row["event_id"],
                            ))

                            previous_hash = event_hash

                connection.execute("""
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_update
                    BEFORE UPDATE ON audit_events
                    BEGIN
                        SELECT RAISE(
                            ABORT,
                            'Audit events are append-only'
                        );
                    END
                """)

                connection.execute("""
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
                    BEFORE DELETE ON audit_events
                    BEGIN
                        SELECT RAISE(
                            ABORT,
                            'Audit events are append-only'
                        );
                    END
                """)

        except AuditRepositoryError:
            self.close()
            raise
        except sqlite3.Error:
            self.close()
            raise AuditRepositoryError(
                "Could not initialize audit storage"
            ) from None

    def append(self, event: AuditEvent) -> UUID:
        if not isinstance(event, AuditEvent):
            raise TypeError("event must be an AuditEvent")

        try:
            with self._connection() as connection:
                last_event = connection.execute("""
                    SELECT sequence, event_hash
                    FROM audit_events
                    ORDER BY sequence DESC
                    LIMIT 1
                """).fetchone()

                sequence = (
                    last_event["sequence"] + 1
                    if last_event
                    else 1
                )

                previous_hash = (
                    last_event["event_hash"]
                    if last_event
                    else None
                )

                event_data = {
                    "sequence": sequence,
                    "event_id": str(event.event_id),
                    "schema_version": event.schema_version,
                    "timestamp": event.timestamp.isoformat(),
                    "event_type": event.event_type,
                    "review_reference": str(event.review_reference),
                    "decision": event.decision,
                    "category": event.category.value,
                    "confidence": event.confidence,
                    "eligible_for_review": int(event.eligible_for_review),
                }

                canonical_data = {
                    **event_data,
                    "previous_event_hash": previous_hash,
                }

                encoded_data = json.dumps(
                    canonical_data,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")

                event_hash = hashlib.sha256(encoded_data).hexdigest()

                connection.execute("""
                    INSERT INTO audit_events (
                        sequence,
                        event_id,
                        schema_version,
                        timestamp,
                        event_type,
                        review_reference,
                        decision,
                        category,
                        confidence,
                        eligible_for_review,
                        previous_event_hash,
                        event_hash
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    sequence,
                    event_data["event_id"],
                    event_data["schema_version"],
                    event_data["timestamp"],
                    event_data["event_type"],
                    event_data["review_reference"],
                    event_data["decision"],
                    event_data["category"],
                    event_data["confidence"],
                    event_data["eligible_for_review"],
                    previous_hash,
                    event_hash,
                ))

            return event.event_id

        except sqlite3.IntegrityError:
            raise AuditRepositoryError(
                "Audit event violates storage constraints or already exists"
            ) from None
        except sqlite3.Error:
            raise AuditRepositoryError(
                "Could not persist audit event"
            ) from None

    def get_by_id(self, event_id: UUID) -> dict | None:
        if not isinstance(event_id, UUID):
            raise TypeError("event_id must be a UUID")

        try:
            with self._connection() as connection:
                row = connection.execute(
                    "SELECT * FROM audit_events WHERE event_id = ?",
                    (str(event_id),),
                ).fetchone()

            return dict(row) if row else None

        except sqlite3.Error:
            raise AuditRepositoryError(
                "Could not read audit event"
            ) from None

    def list_events(self) -> list[dict]:
        try:
            with self._connection() as connection:
                rows = connection.execute("""
                    SELECT * FROM audit_events
                    ORDER BY sequence ASC
                """).fetchall()

            return [dict(row) for row in rows]

        except sqlite3.Error:
            raise AuditRepositoryError(
                "Could not read audit history"
            ) from None

    def verify_integrity(self) -> bool:
        try:
            with self._connection() as connection:
                rows = connection.execute("""
                    SELECT * FROM audit_events
                    ORDER BY sequence ASC
                """).fetchall()

            previous_hash = None
            expected_sequence = 1

            for row in rows:
                if row["sequence"] != expected_sequence:
                    return False

                if row["previous_event_hash"] != previous_hash:
                    return False

                calculated_hash = self._canonical_hash(
                    row,
                    previous_hash,
                )

                if row["event_hash"] != calculated_hash:
                    return False

                previous_hash = calculated_hash
                expected_sequence += 1

            return True

        except sqlite3.Error:
            raise AuditRepositoryError(
                "Could not verify audit history"
            ) from None
