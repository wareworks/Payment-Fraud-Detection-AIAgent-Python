"""SQLite persistence and idempotent JSONL projection for the local demo only."""

import json
import os
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock

from fraud_detection.gateways import PaymentGatewayResult


class DemoStorageError(RuntimeError):
    """A demo-owned database operation failed with a safe error code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class StoredAttempt:
    attempt_id: str
    attempt_number: int
    operation: str
    outcome: str
    payment_status: str | None
    amount_minor: int | None
    failure_code: str | None
    idempotency_key: str
    created_at: str


@dataclass(frozen=True, slots=True)
class StoredEvent:
    event_id: str
    event_type: str
    created_at: str
    payload: dict[str, object]
    projected: bool


@dataclass(frozen=True, slots=True)
class StoredEmailOutboxEntry:
    outbox_id: str
    recipient: str
    subject: str
    body: str
    status: str
    created_at: str


@dataclass(frozen=True, slots=True)
class StoredPayment:
    payment_id: str
    transaction_id: str
    tenant_id: str
    region: str
    amount_minor: int
    currency: str
    decision: str
    payment_status: str
    updated_at: str
    attempts: tuple[StoredAttempt, ...]
    events: tuple[StoredEvent, ...]
    email_outbox: StoredEmailOutboxEntry


@dataclass(frozen=True, slots=True)
class EventProjectionResult:
    status: str
    appended_count: int
    pending_count: int
    error_code: str | None
    event_file: str


class DemoStore:
    """Own demo payments and outbox records in a dedicated local SQLite file."""

    def __init__(self, data_directory: Path) -> None:
        self.data_directory = data_directory.resolve()
        self.data_directory.mkdir(parents=True, exist_ok=True)
        self.database_path = self.data_directory / "demo.sqlite3"
        self.event_file_path = self.data_directory / "events.jsonl"
        self._lock = Lock()
        self._projection_lock = Lock()
        try:
            self._connection = sqlite3.connect(
                self.database_path,
                timeout=5.0,
                check_same_thread=False,
                isolation_level=None,
            )
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute("PRAGMA busy_timeout = 5000")
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._initialize_schema()
        except sqlite3.Error as error:
            raise DemoStorageError("database_initialization_failed") from error

    def next_sequence(self) -> int:
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                row = self._connection.execute(
                    "SELECT value FROM demo_sequence WHERE name = 'payment'"
                ).fetchone()
                sequence = 1 if row is None else int(row["value"]) + 1
                self._connection.execute(
                    """
                    INSERT INTO demo_sequence (name, value) VALUES ('payment', ?)
                    ON CONFLICT(name) DO UPDATE SET value = excluded.value
                    """,
                    (sequence,),
                )
                self._connection.commit()
                return sequence
            except sqlite3.Error as error:
                self._connection.rollback()
                raise DemoStorageError("database_sequence_failed") from error

    def record_payment(
        self,
        *,
        payment_id: str,
        transaction_id: str,
        tenant_id: str,
        region: str,
        amount_minor: int,
        currency: str,
        decision: str,
        gateway_operations: Sequence[PaymentGatewayResult],
        notification_status: str,
        notification_subject: str,
        notification_body: str,
    ) -> None:
        if not gateway_operations:
            raise ValueError("a demo payment must record at least one gateway attempt")

        updated_at = datetime.now(UTC).isoformat()
        payment_status = (
            gateway_operations[-1].payment_status.value
            if gateway_operations[-1].payment_status is not None
            else "FAILED"
        )
        attempts_and_events = tuple(
            self._attempt_and_event(
                result,
                attempt_number=index,
                tenant_id=tenant_id,
                region=region,
            )
            for index, result in enumerate(gateway_operations, start=1)
        )
        outbox_id = f"{transaction_id}:email"

        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                self._connection.execute(
                    """
                    INSERT INTO demo_payments (
                        payment_id, transaction_id, tenant_id, region,
                        amount_minor, currency, decision, payment_status, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        payment_id,
                        transaction_id,
                        tenant_id,
                        region,
                        amount_minor,
                        currency,
                        decision,
                        payment_status,
                        updated_at,
                    ),
                )
                for attempt, event in attempts_and_events:
                    self._connection.execute(
                        """
                        INSERT INTO demo_attempts (
                            attempt_id, payment_id, transaction_id, attempt_number,
                            operation, outcome, payment_status, amount_minor,
                            failure_code, idempotency_key, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            attempt.attempt_id,
                            payment_id,
                            transaction_id,
                            attempt.attempt_number,
                            attempt.operation,
                            attempt.outcome,
                            attempt.payment_status,
                            attempt.amount_minor,
                            attempt.failure_code,
                            attempt.idempotency_key,
                            attempt.created_at,
                        ),
                    )
                    self._connection.execute(
                        """
                        INSERT INTO demo_events (
                            event_id, payment_id, event_type, created_at, payload_json
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            event["event_id"],
                            payment_id,
                            event["event_type"],
                            event["created_at"],
                            json.dumps(
                                event,
                                sort_keys=True,
                                separators=(",", ":"),
                            ),
                        ),
                    )
                self._connection.execute(
                    """
                    INSERT INTO demo_email_outbox (
                        outbox_id, payment_id, recipient, subject, body, status,
                        created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        outbox_id,
                        payment_id,
                        "fraud-ops@example.invalid",
                        notification_subject,
                        notification_body,
                        notification_status,
                        updated_at,
                    ),
                )
                self._connection.commit()
            except sqlite3.Error as error:
                self._connection.rollback()
                raise DemoStorageError("database_write_failed") from error

    def get_payment(self, transaction_id: str) -> StoredPayment:
        with self._lock:
            try:
                payment = self._connection.execute(
                    """
                    SELECT * FROM demo_payments WHERE transaction_id = ?
                    """,
                    (transaction_id,),
                ).fetchone()
                if payment is None:
                    raise DemoStorageError("payment_record_not_found")
                attempts = self._connection.execute(
                    """
                    SELECT * FROM demo_attempts
                    WHERE transaction_id = ? ORDER BY attempt_number
                    """,
                    (transaction_id,),
                ).fetchall()
                event_rows = self._connection.execute(
                    """
                    SELECT * FROM demo_events
                    WHERE payment_id = ? ORDER BY created_at, event_id
                    """,
                    (payment["payment_id"],),
                ).fetchall()
                outbox = self._connection.execute(
                    """
                    SELECT * FROM demo_email_outbox WHERE payment_id = ?
                    """,
                    (payment["payment_id"],),
                ).fetchone()
                if outbox is None:
                    raise DemoStorageError("email_outbox_record_not_found")
                return StoredPayment(
                    payment_id=payment["payment_id"],
                    transaction_id=payment["transaction_id"],
                    tenant_id=payment["tenant_id"],
                    region=payment["region"],
                    amount_minor=payment["amount_minor"],
                    currency=payment["currency"],
                    decision=payment["decision"],
                    payment_status=payment["payment_status"],
                    updated_at=payment["updated_at"],
                    attempts=tuple(
                        StoredAttempt(
                            attempt_id=row["attempt_id"],
                            attempt_number=row["attempt_number"],
                            operation=row["operation"],
                            outcome=row["outcome"],
                            payment_status=row["payment_status"],
                            amount_minor=row["amount_minor"],
                            failure_code=row["failure_code"],
                            idempotency_key=row["idempotency_key"],
                            created_at=row["created_at"],
                        )
                        for row in attempts
                    ),
                    events=tuple(
                        StoredEvent(
                            event_id=row["event_id"],
                            event_type=row["event_type"],
                            created_at=row["created_at"],
                            payload=json.loads(row["payload_json"]),
                            projected=row["projected_at"] is not None,
                        )
                        for row in event_rows
                    ),
                    email_outbox=StoredEmailOutboxEntry(
                        outbox_id=outbox["outbox_id"],
                        recipient=outbox["recipient"],
                        subject=outbox["subject"],
                        body=outbox["body"],
                        status=outbox["status"],
                        created_at=outbox["created_at"],
                    ),
                )
            except (sqlite3.Error, ValueError) as error:
                raise DemoStorageError("database_read_failed") from error

    def project_pending_events(self) -> EventProjectionResult:
        with self._projection_lock:
            try:
                pending = self._pending_events()
            except (sqlite3.Error, ValueError) as error:
                raise DemoStorageError("database_projection_read_failed") from error
            if not pending:
                return EventProjectionResult(
                    status="CURRENT",
                    appended_count=0,
                    pending_count=0,
                    error_code=None,
                    event_file=str(self.event_file_path),
                )

            try:
                existing_ids = self._read_event_ids()
            except FileNotFoundError:
                existing_ids = set()
            except (OSError, ValueError, json.JSONDecodeError):
                return self._projection_failure(
                    len(pending),
                    "event_file_read_failed",
                )

            missing = [
                event for event in pending if event["event_id"] not in existing_ids
            ]
            try:
                if missing:
                    with self.event_file_path.open(
                        "a",
                        encoding="utf-8",
                        newline="\n",
                    ) as event_file:
                        for event in missing:
                            event_file.write(
                                json.dumps(
                                    event,
                                    sort_keys=True,
                                    separators=(",", ":"),
                                )
                                + "\n"
                            )
                        event_file.flush()
                        os.fsync(event_file.fileno())
            except OSError:
                return self._projection_failure(
                    len(pending),
                    "event_file_write_failed",
                )

            try:
                self._mark_projected(
                    [str(event["event_id"]) for event in pending]
                )
            except sqlite3.Error:
                return self._projection_failure(
                    len(pending),
                    "projection_marker_write_failed",
                )
            return EventProjectionResult(
                status="PROJECTED",
                appended_count=len(missing),
                pending_count=0,
                error_code=None,
                event_file=str(self.event_file_path),
            )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def _initialize_schema(self) -> None:
        version = self._connection.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1):
            raise RuntimeError("unsupported demo database schema version")
        statements = (
            """
            CREATE TABLE IF NOT EXISTS demo_sequence (
                name TEXT PRIMARY KEY,
                value INTEGER NOT NULL CHECK (value >= 0)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS demo_payments (
                payment_id TEXT PRIMARY KEY,
                transaction_id TEXT NOT NULL UNIQUE,
                tenant_id TEXT NOT NULL,
                region TEXT NOT NULL,
                amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
                currency TEXT NOT NULL,
                decision TEXT NOT NULL,
                payment_status TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS demo_attempts (
                attempt_id TEXT PRIMARY KEY,
                payment_id TEXT NOT NULL REFERENCES demo_payments(payment_id),
                transaction_id TEXT NOT NULL,
                attempt_number INTEGER NOT NULL CHECK (attempt_number > 0),
                operation TEXT NOT NULL,
                outcome TEXT NOT NULL,
                payment_status TEXT,
                amount_minor INTEGER,
                failure_code TEXT,
                idempotency_key TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                UNIQUE (transaction_id, attempt_number)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS demo_events (
                event_id TEXT PRIMARY KEY,
                payment_id TEXT NOT NULL REFERENCES demo_payments(payment_id),
                event_type TEXT NOT NULL,
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                projected_at TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS demo_email_outbox (
                outbox_id TEXT PRIMARY KEY,
                payment_id TEXT NOT NULL REFERENCES demo_payments(payment_id),
                recipient TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE (payment_id, recipient)
            )
            """,
        )
        for statement in statements:
            self._connection.execute(statement)
        if version == 0:
            self._connection.execute("PRAGMA user_version = 1")

    def _attempt_and_event(
        self,
        result: PaymentGatewayResult,
        *,
        attempt_number: int,
        tenant_id: str,
        region: str,
    ) -> tuple[StoredAttempt, dict[str, object]]:
        created_at = result.completed_at.isoformat()
        attempt_id = f"{result.transaction_id}:attempt:{attempt_number}"
        payment_status = (
            result.payment_status.value if result.payment_status is not None else None
        )
        attempt = StoredAttempt(
            attempt_id=attempt_id,
            attempt_number=attempt_number,
            operation=result.operation.value,
            outcome=result.outcome.value,
            payment_status=payment_status,
            amount_minor=result.amount_minor,
            failure_code=result.failure_code,
            idempotency_key=result.idempotency_key,
            created_at=created_at,
        )
        event: dict[str, object] = {
            "event_id": attempt_id,
            "event_type": "mock_gateway_attempt",
            "created_at": created_at,
            "tenant_id": tenant_id,
            "transaction_id": result.transaction_id,
            "payment_id": result.payment_id,
            "region": region,
            "attempt_number": attempt_number,
            "operation": result.operation.value,
            "outcome": result.outcome.value,
            "payment_status": payment_status,
            "amount_minor": result.amount_minor,
            "failure_code": result.failure_code,
            "gateway_reference": result.gateway_reference,
            "correlation_id": result.correlation_id,
        }
        return attempt, event

    def _pending_events(self) -> list[dict[str, object]]:
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT payload_json FROM demo_events
                WHERE projected_at IS NULL
                ORDER BY created_at, event_id
                """
            ).fetchall()
            events: list[dict[str, object]] = []
            for row in rows:
                event = json.loads(row["payload_json"])
                if not isinstance(event, dict) or not isinstance(
                    event.get("event_id"), str
                ):
                    raise ValueError("stored event payload is invalid")
                events.append(event)
            return events

    def _read_event_ids(self) -> set[str]:
        existing_ids: set[str] = set()
        with self.event_file_path.open("r", encoding="utf-8") as event_file:
            for line in event_file:
                event = json.loads(line)
                if not isinstance(event, dict) or not isinstance(
                    event.get("event_id"), str
                ):
                    raise ValueError("event file contains an invalid record")
                existing_ids.add(event["event_id"])
        return existing_ids

    def _mark_projected(self, event_ids: Sequence[str]) -> None:
        projected_at = datetime.now(UTC).isoformat()
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.executemany(
                    """
                    UPDATE demo_events SET projected_at = ?
                    WHERE event_id = ? AND projected_at IS NULL
                    """,
                    [(projected_at, event_id) for event_id in event_ids],
                )
                self._connection.commit()
            except sqlite3.Error:
                self._connection.rollback()
                raise

    def _projection_failure(
        self,
        pending_count: int,
        error_code: str,
    ) -> EventProjectionResult:
        return EventProjectionResult(
            status="PENDING",
            appended_count=0,
            pending_count=pending_count,
            error_code=error_code,
            event_file=str(self.event_file_path),
        )
