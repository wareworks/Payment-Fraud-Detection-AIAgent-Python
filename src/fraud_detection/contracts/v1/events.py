"""Versioned provider-neutral event envelopes."""

from enum import StrEnum
from typing import Literal

from pydantic import Field

from fraud_detection.contracts.v1.models import (
    AwareDateTime,
    ContractModel,
    JsonValue,
    NonEmptyString,
)


class EventType(StrEnum):
    PAYMENT_CREATED = "PAYMENT_CREATED"
    PAYMENT_AUTHORIZED = "PAYMENT_AUTHORIZED"
    PAYMENT_CAPTURED = "PAYMENT_CAPTURED"
    PAYMENT_FAILED = "PAYMENT_FAILED"
    REFUND_CREATED = "REFUND_CREATED"
    REFUND_COMPLETED = "REFUND_COMPLETED"
    CHARGEBACK_CREATED = "CHARGEBACK_CREATED"
    CUSTOMER_CREATED = "CUSTOMER_CREATED"
    LOGIN_DETECTED = "LOGIN_DETECTED"
    DEVICE_REGISTERED = "DEVICE_REGISTERED"
    PAYMENT_METHOD_ADDED = "PAYMENT_METHOD_ADDED"
    ADDRESS_CHANGED = "ADDRESS_CHANGED"


class EventEnvelope(ContractModel):
    """A v1 event with correlation metadata and a JSON-compatible payload."""

    event_id: NonEmptyString
    event_type: EventType
    schema_version: Literal[1] = 1
    occurred_at: AwareDateTime
    correlation_id: NonEmptyString
    tenant_id: NonEmptyString | None = None
    transaction_id: NonEmptyString | None = None
    payload: dict[str, JsonValue] = Field(default_factory=dict)
