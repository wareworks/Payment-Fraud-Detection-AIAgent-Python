"""Application boundary for explicitly authorized payment-action execution."""

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from fraud_detection.contracts.v1 import PaymentAction, PaymentActionResult


@dataclass(frozen=True, slots=True)
class PaymentActionAuthorization:
    """Caller-supplied authorization record bound to one exact action."""

    authorization_id: str
    authorized_by: str
    action_id: str
    transaction_id: str
    idempotency_key: str
    correlation_id: str
    authorized_at: datetime

    def __post_init__(self) -> None:
        for field_name, value in (
            ("authorization_id", self.authorization_id),
            ("authorized_by", self.authorized_by),
            ("action_id", self.action_id),
            ("transaction_id", self.transaction_id),
            ("idempotency_key", self.idempotency_key),
            ("correlation_id", self.correlation_id),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must not be empty")
        if not isinstance(self.authorized_at, datetime) or (
            self.authorized_at.tzinfo is None
            or self.authorized_at.utcoffset() is None
        ):
            raise ValueError("authorized_at must include a timezone")

    def matches(self, action: PaymentAction) -> bool:
        return (
            self.action_id == action.action_id
            and self.transaction_id == action.transaction_id
            and self.idempotency_key == action.idempotency_key
            and self.correlation_id == action.correlation_id
        )


class PaymentActionPort(Protocol):
    def execute(
        self,
        action: PaymentAction,
        authorization: PaymentActionAuthorization | None = None,
    ) -> PaymentActionResult: ...
