"""In-memory notification provider with controllable failure outcomes."""

import hashlib
from threading import Lock

from fraud_detection.contracts.v1 import AlertEvent
from fraud_detection.ports.outbound.notifications import NotificationProviderFailure


class MockNotificationProvider:
    """Record successful sends in memory; never contacts an external system."""

    def __init__(
        self,
        failures: tuple[NotificationProviderFailure, ...] = (),
    ) -> None:
        self._failures = list(failures)
        self._attempts: list[tuple[AlertEvent, str]] = []
        self._deliveries: list[tuple[AlertEvent, str, str]] = []
        self._references_by_key: dict[str, str] = {}
        self._lock = Lock()

    @property
    def attempts(self) -> tuple[tuple[AlertEvent, str], ...]:
        with self._lock:
            return tuple(
                (event.model_copy(deep=True), key) for event, key in self._attempts
            )

    @property
    def deliveries(self) -> tuple[tuple[AlertEvent, str, str], ...]:
        with self._lock:
            return tuple(
                (event.model_copy(deep=True), key, reference)
                for event, key, reference in self._deliveries
            )

    def send(self, event: AlertEvent, *, idempotency_key: str) -> str:
        with self._lock:
            previous = self._references_by_key.get(idempotency_key)
            if previous is not None:
                return previous

            self._attempts.append((event.model_copy(deep=True), idempotency_key))
            if self._failures:
                raise self._failures.pop(0)

            reference = "mock-" + hashlib.sha256(
                idempotency_key.encode("utf-8")
            ).hexdigest()[:16]
            self._references_by_key[idempotency_key] = reference
            self._deliveries.append(
                (event.model_copy(deep=True), idempotency_key, reference)
            )
            return reference
