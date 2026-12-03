"""Bounded in-memory event provider for deterministic tests and local demos."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from threading import Lock

from fraud_detection.contracts.v1 import EventEnvelope
from fraud_detection.ports.outbound.events import EventDelivery


class EventQueueFull(RuntimeError):
    """Raised when the in-memory provider has reached its pending-event bound."""


@dataclass(frozen=True)
class _QueuedEvent:
    event: EventEnvelope
    attempt: int


class _MemoryDelivery:
    def __init__(self, provider: InMemoryEventProvider, queued: _QueuedEvent) -> None:
        self._provider = provider
        self._queued = queued
        self.event = queued.event.model_copy(deep=True)
        self.attempt = queued.attempt
        self._lock = Lock()
        self._settled = False

    def acknowledge(self) -> None:
        self._settle("acknowledge")

    def retry(self, failure_code: str) -> bool:
        self._validate_failure_code(failure_code)
        return self._settle("retry", failure_code)

    def reject(self, failure_code: str) -> None:
        self._validate_failure_code(failure_code)
        self._settle("reject", failure_code)

    def _settle(self, action: str, failure_code: str | None = None) -> bool:
        with self._lock:
            if self._settled:
                raise RuntimeError("event delivery is already settled")
            rescheduled = self._provider._settle(
                self._queued, action, failure_code
            )
            self._settled = True
            return rescheduled

    @staticmethod
    def _validate_failure_code(failure_code: str) -> None:
        if not isinstance(failure_code, str) or not failure_code.strip():
            raise ValueError("failure_code must not be empty")


class InMemoryEventProvider:
    """FIFO event queue with explicit settlement and a finite pending bound."""

    def __init__(
        self,
        *,
        max_pending: int = 1000,
        history_limit: int = 1000,
    ) -> None:
        if type(max_pending) is not int or max_pending < 1:
            raise ValueError("max_pending must be a positive integer")
        if type(history_limit) is not int or history_limit < 1:
            raise ValueError("history_limit must be a positive integer")
        self._max_pending = max_pending
        self._pending: deque[_QueuedEvent] = deque()
        self._published: deque[EventEnvelope] = deque(maxlen=history_limit)
        self._acknowledged: deque[EventEnvelope] = deque(maxlen=history_limit)
        self._retries: deque[tuple[EventEnvelope, int, str]] = deque(
            maxlen=history_limit
        )
        self._rejected: deque[tuple[EventEnvelope, int, str]] = deque(
            maxlen=history_limit
        )
        self._lock = Lock()

    @property
    def published(self) -> tuple[EventEnvelope, ...]:
        with self._lock:
            return tuple(event.model_copy(deep=True) for event in self._published)

    @property
    def acknowledged(self) -> tuple[EventEnvelope, ...]:
        with self._lock:
            return tuple(event.model_copy(deep=True) for event in self._acknowledged)

    @property
    def retries(self) -> tuple[tuple[EventEnvelope, int, str], ...]:
        with self._lock:
            return tuple(
                (event.model_copy(deep=True), attempt, code)
                for event, attempt, code in self._retries
            )

    @property
    def rejected(self) -> tuple[tuple[EventEnvelope, int, str], ...]:
        with self._lock:
            return tuple(
                (event.model_copy(deep=True), attempt, code)
                for event, attempt, code in self._rejected
            )

    @property
    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    def publish(self, event: EventEnvelope) -> None:
        with self._lock:
            if len(self._pending) >= self._max_pending:
                raise EventQueueFull("event queue capacity reached")
            stored = event.model_copy(deep=True)
            self._pending.append(_QueuedEvent(stored, 1))
            self._published.append(stored.model_copy(deep=True))

    def claim(self) -> EventDelivery | None:
        with self._lock:
            if not self._pending:
                return None
            queued = self._pending.popleft()
        return _MemoryDelivery(self, queued)

    def _settle(
        self,
        queued: _QueuedEvent,
        action: str,
        failure_code: str | None,
    ) -> bool:
        with self._lock:
            event = queued.event.model_copy(deep=True)
            if action == "acknowledge":
                self._acknowledged.append(event)
                return True
            elif action == "retry":
                if len(self._pending) >= self._max_pending:
                    self._rejected.append(
                        (event, queued.attempt, "event_queue_capacity_reached")
                    )
                    return False
                if failure_code is None:
                    raise ValueError("retry requires a failure code")
                self._retries.append((event, queued.attempt, failure_code))
                self._pending.append(_QueuedEvent(event, queued.attempt + 1))
                return True
            if action != "reject" or failure_code is None:
                raise ValueError("reject requires a failure code")
            self._rejected.append((event, queued.attempt, failure_code))
            return True
