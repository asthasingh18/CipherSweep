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

    def _initialize_database(self):
        try:
            with self._connection() as connection:
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS audit_events (
                        event_id TEXT PRIMARY KEY,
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
                        CHECK (
                            decision != 'approved'
                            OR eligible_for_review = 1
                        )
                    )
                """)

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
                connection.execute("""
                    INSERT INTO audit_events (
                        event_id,
                        schema_version,
                        timestamp,
                        event_type,
                        review_reference,
                        decision,
                        category,
                        confidence,
                        eligible_for_review
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    str(event.event_id),
                    event.schema_version,
                    event.timestamp.isoformat(),
                    event.event_type,
                    str(event.review_reference),
                    event.decision,
                    event.category.value,
                    event.confidence,
                    int(event.eligible_for_review),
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
                    ORDER BY timestamp ASC, event_id ASC
                """).fetchall()

            return [dict(row) for row in rows]

        except sqlite3.Error:
            raise AuditRepositoryError(
                "Could not read audit history"
            ) from None
