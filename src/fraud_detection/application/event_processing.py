"""Provider-independent, bounded event consumption and idempotency."""

import json
from dataclasses import dataclass
from enum import StrEnum
from hashlib import sha256
from threading import BoundedSemaphore, Lock
from typing import Protocol

from fraud_detection.contracts.v1 import EventEnvelope
from fraud_detection.ports.outbound.events import EventDelivery, EventProvider


class EventProcessingFailure(Exception):
    """A handler failure with an explicit safe code and retry policy."""

    def __init__(self, failure_code: str, *, retryable: bool = False) -> None:
        if not isinstance(failure_code, str) or not failure_code.strip():
            raise ValueError("failure_code must not be empty")
        if not isinstance(retryable, bool):
            raise TypeError("retryable must be a boolean")
        super().__init__(failure_code)
        self.failure_code = failure_code
        self.retryable = retryable


class EventHandler(Protocol):
    def handle(self, event: EventEnvelope) -> None: ...


class EventProcessingStatus(StrEnum):
    IDLE = "IDLE"
    BUSY = "BUSY"
    PROCESSED = "PROCESSED"
    DUPLICATE = "DUPLICATE"
    CONFLICT = "CONFLICT"
    RETRY_SCHEDULED = "RETRY_SCHEDULED"
    REJECTED = "REJECTED"
    CAPACITY_EXCEEDED = "CAPACITY_EXCEEDED"


@dataclass(frozen=True)
class EventProcessingResult:
    status: EventProcessingStatus
    event_id: str | None = None
    failure_code: str | None = None


class _IdempotencyState(StrEnum):
    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


@dataclass(frozen=True)
class _IdempotencyRecord:
    fingerprint: str
    state: _IdempotencyState


class EventConsumer:
    """Process one claimed event per call with finite attempts and dedup state."""

    def __init__(
        self,
        provider: EventProvider,
        handler: EventHandler,
        *,
        max_attempts: int = 3,
        max_idempotency_entries: int = 10_000,
        max_concurrency: int = 8,
    ) -> None:
        if type(max_attempts) is not int or max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        if (
            type(max_idempotency_entries) is not int
            or max_idempotency_entries < 1
        ):
            raise ValueError("max_idempotency_entries must be a positive integer")
        if type(max_concurrency) is not int or max_concurrency < 1:
            raise ValueError("max_concurrency must be a positive integer")
        self._provider = provider
        self._handler = handler
        self._max_attempts = max_attempts
        self._max_idempotency_entries = max_idempotency_entries
        self._worker_slots = BoundedSemaphore(max_concurrency)
        self._state_lock = Lock()
        self._records: dict[str, _IdempotencyRecord] = {}
        self._event_locks: dict[str, Lock] = {}

    def consume_one(self) -> EventProcessingResult:
        """Claim and settle at most one event; unexpected handler errors propagate."""
        if not self._worker_slots.acquire(blocking=False):
            return EventProcessingResult(EventProcessingStatus.BUSY)
        try:
            delivery = self._provider.claim()
            if delivery is None:
                return EventProcessingResult(EventProcessingStatus.IDLE)
            return self._process_delivery(delivery)
        finally:
            self._worker_slots.release()

    def _process_delivery(self, delivery: EventDelivery) -> EventProcessingResult:
        event = delivery.event
        canonical_event = json.dumps(
            event.model_dump(mode="json"),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        fingerprint = sha256(canonical_event.encode("utf-8")).hexdigest()
        with self._state_lock:
            record = self._records.get(event.event_id)
            if record is not None and record.fingerprint != fingerprint:
                delivery.reject("event_id_conflict")
                return EventProcessingResult(
                    EventProcessingStatus.CONFLICT,
                    event.event_id,
                    "event_id_conflict",
                )
            if record is None:
                if len(self._records) >= self._max_idempotency_entries:
                    delivery.reject("idempotency_capacity_reached")
                    return EventProcessingResult(
                        EventProcessingStatus.CAPACITY_EXCEEDED,
                        event.event_id,
                        "idempotency_capacity_reached",
                    )
                self._records[event.event_id] = _IdempotencyRecord(
                    fingerprint, _IdempotencyState.PENDING
                )
            event_lock = self._event_locks.setdefault(event.event_id, Lock())

        with event_lock:
            with self._state_lock:
                record = self._records[event.event_id]
                if record.state in (
                    _IdempotencyState.COMPLETED,
                    _IdempotencyState.FAILED,
                ):
                    delivery.acknowledge()
                    return EventProcessingResult(
                        EventProcessingStatus.DUPLICATE, event.event_id
                    )
                self._records[event.event_id] = _IdempotencyRecord(
                    fingerprint, _IdempotencyState.PROCESSING
                )

            settled = False
            try:
                try:
                    self._handler.handle(event)
                except EventProcessingFailure as failure:
                    if failure.retryable and delivery.attempt < self._max_attempts:
                        rescheduled = delivery.retry(failure.failure_code)
                        state = (
                            _IdempotencyState.PENDING
                            if rescheduled
                            else _IdempotencyState.FAILED
                        )
                        self._set_state(event.event_id, fingerprint, state)
                        settled = True
                        if rescheduled:
                            return EventProcessingResult(
                                EventProcessingStatus.RETRY_SCHEDULED,
                                event.event_id,
                                failure.failure_code,
                            )
                        return EventProcessingResult(
                            EventProcessingStatus.REJECTED,
                            event.event_id,
                            "retry_capacity_exceeded",
                        )
                    delivery.reject(failure.failure_code)
                    self._set_state(
                        event.event_id, fingerprint, _IdempotencyState.FAILED
                    )
                    settled = True
                    return EventProcessingResult(
                        EventProcessingStatus.REJECTED,
                        event.event_id,
                        failure.failure_code,
                    )

                delivery.acknowledge()
                self._set_state(
                    event.event_id, fingerprint, _IdempotencyState.COMPLETED
                )
                settled = True
                return EventProcessingResult(
                    EventProcessingStatus.PROCESSED, event.event_id
                )
            finally:
                if not settled:
                    delivery.reject("handler_error")
                    self._set_state(
                        event.event_id, fingerprint, _IdempotencyState.FAILED
                    )

    def _set_state(
        self,
        event_id: str,
        fingerprint: str,
        state: _IdempotencyState,
    ) -> None:
        with self._state_lock:
            self._records[event_id] = _IdempotencyRecord(fingerprint, state)
