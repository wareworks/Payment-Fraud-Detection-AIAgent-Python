"""Provider-neutral notification delivery boundary."""

from typing import Protocol

from fraud_detection.contracts.v1 import AlertEvent


class NotificationProviderFailure(Exception):
    """A provider failure with a safe code and explicit retry policy."""

    def __init__(self, failure_code: str, *, retryable: bool = False) -> None:
        if not isinstance(failure_code, str) or not failure_code.strip():
            raise ValueError("failure_code must not be empty")
        if not isinstance(retryable, bool):
            raise TypeError("retryable must be a boolean")
        super().__init__(failure_code)
        self.failure_code = failure_code
        self.retryable = retryable


class NotificationProvider(Protocol):
    def send(self, event: AlertEvent, *, idempotency_key: str) -> str | None: ...
