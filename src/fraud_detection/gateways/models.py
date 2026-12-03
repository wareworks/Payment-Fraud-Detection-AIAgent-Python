"""Provider-neutral request and result models for gateway operations."""

from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from fraud_detection.contracts.v1.models import (
    AwareDateTime,
    CurrencyCode,
    NonEmptyString,
)


class GatewayOperation(StrEnum):
    AUTHORIZE = "AUTHORIZE"
    CAPTURE = "CAPTURE"
    HOLD = "HOLD"
    RELEASE = "RELEASE"
    BLOCK = "BLOCK"
    REFUND = "REFUND"
    CHARGEBACK = "CHARGEBACK"


class GatewayPaymentStatus(StrEnum):
    AUTHORIZED = "AUTHORIZED"
    CAPTURED = "CAPTURED"
    PARTIALLY_REFUNDED = "PARTIALLY_REFUNDED"
    REFUNDED = "REFUNDED"
    HELD = "HELD"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"
    CHARGEBACK = "CHARGEBACK"


class GatewayOperationOutcome(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    REJECTED = "REJECTED"


class PaymentGatewayRequest(BaseModel):
    """A gateway operation request containing references, never card data."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    operation: GatewayOperation
    payment_id: NonEmptyString
    transaction_id: NonEmptyString
    idempotency_key: NonEmptyString
    correlation_id: NonEmptyString
    currency: CurrencyCode
    amount_minor: int | None = Field(default=None, gt=0, strict=True)
    payment_method_ref: NonEmptyString | None = None

    @model_validator(mode="after")
    def validate_operation_fields(self) -> Self:
        amount_required = self.operation in {
            GatewayOperation.AUTHORIZE,
            GatewayOperation.CAPTURE,
            GatewayOperation.REFUND,
        }
        if amount_required != (self.amount_minor is not None):
            raise ValueError(
                "amount_minor is required only for authorize, capture, and refund"
            )
        if (self.operation is GatewayOperation.AUTHORIZE) != (
            self.payment_method_ref is not None
        ):
            raise ValueError(
                "payment_method_ref is required only for authorization"
            )
        return self


class PaymentGatewayResult(BaseModel):
    """The deterministic outcome and synthetic state of one gateway operation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    operation: GatewayOperation
    outcome: GatewayOperationOutcome
    payment_id: NonEmptyString
    transaction_id: NonEmptyString
    idempotency_key: NonEmptyString
    correlation_id: NonEmptyString
    payment_status: GatewayPaymentStatus | None = None
    amount_minor: int | None = Field(default=None, gt=0, strict=True)
    authorized_amount_minor: int | None = Field(default=None, ge=0, strict=True)
    captured_amount_minor: int | None = Field(default=None, ge=0, strict=True)
    refunded_amount_minor: int | None = Field(default=None, ge=0, strict=True)
    gateway_reference: NonEmptyString | None = None
    completed_at: AwareDateTime
    failure_code: NonEmptyString | None = None
    idempotent_replay: bool = False

    @model_validator(mode="after")
    def validate_outcome_fields(self) -> Self:
        if self.outcome is GatewayOperationOutcome.SUCCEEDED:
            if self.payment_status is None or self.failure_code is not None:
                raise ValueError(
                    "successful results require payment state and no failure code"
                )
        elif self.failure_code is None:
            raise ValueError("failed and rejected results require a failure code")
        if self.outcome is GatewayOperationOutcome.REJECTED:
            if self.gateway_reference is not None or self.idempotent_replay:
                raise ValueError("rejected results cannot have a gateway reference")
        return self
