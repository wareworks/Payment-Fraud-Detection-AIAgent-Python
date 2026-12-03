"""Provider-neutral event transport contracts."""

from typing import Protocol

from fraud_detection.contracts.v1 import EventEnvelope


class EventDelivery(Protocol):
    """A claimed event that must be acknowledged, retried, or rejected."""

    event: EventEnvelope
    attempt: int

    def acknowledge(self) -> None: ...

    def retry(self, failure_code: str) -> bool: ...

    def reject(self, failure_code: str) -> None: ...


class EventProvider(Protocol):
    """Minimal publish/claim port independent of broker-specific clients."""

    def publish(self, event: EventEnvelope) -> None: ...

    def claim(self) -> EventDelivery | None: ...
