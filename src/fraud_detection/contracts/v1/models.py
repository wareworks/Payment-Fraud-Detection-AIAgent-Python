"""JSON-serializable models for the versioned v1 integration boundary."""

from datetime import datetime
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    FiniteFloat,
    StringConstraints,
    model_validator,
)


def _require_timezone(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must include a timezone")
    return value


def _require_datetime_input(value: object) -> object:
    if not isinstance(value, (datetime, str)):
        raise ValueError("datetime must be an ISO 8601 string")
    return value


NonEmptyString = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
CurrencyCode = Annotated[str, StringConstraints(pattern=r"^[A-Z]{3}$")]
AwareDateTime = Annotated[
    datetime,
    BeforeValidator(_require_datetime_input),
    AfterValidator(_require_timezone),
]
type JsonValue = (
    str | int | FiniteFloat | bool | None | list[JsonValue] | dict[str, JsonValue]
)
type IPAddress = IPv4Address | IPv6Address


class ContractModel(BaseModel):
    """Shared JSON validation and extensibility behavior for wire models."""

    model_config = ConfigDict(extra="ignore")


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    ELEVATED = "ELEVATED"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DecisionType(StrEnum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    HOLD = "HOLD"
    BLOCK = "BLOCK"
    RELEASE = "RELEASE"


class RecommendedAction(StrEnum):
    ALLOW = "ALLOW"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    HOLD_PAYMENT = "HOLD_PAYMENT"
    BLOCK_PAYMENT = "BLOCK_PAYMENT"
    RELEASE_PAYMENT = "RELEASE_PAYMENT"


class PaymentActionType(StrEnum):
    HOLD = "HOLD"
    RELEASE = "RELEASE"
    BLOCK = "BLOCK"
    CANCEL = "CANCEL"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    REFUND = "REFUND"
    FREEZE_CUSTOMER = "FREEZE_CUSTOMER"


class PaymentActionStatus(StrEnum):
    REQUESTED = "REQUESTED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"


class PaymentActionOutcome(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    REJECTED = "REJECTED"
    DISABLED = "DISABLED"


class FraudCaseStatus(StrEnum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    CONFIRMED_FRAUD = "CONFIRMED_FRAUD"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    RESOLVED = "RESOLVED"
    ESCALATED = "ESCALATED"


class AlertSeverity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AuditResult(StrEnum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    DENIED = "DENIED"


class CustomerContext(ContractModel):
    account_created_at: AwareDateTime | None = None
    previous_transaction_count: int | None = Field(default=None, ge=0, strict=True)
    metadata: dict[str, JsonValue] = Field(default_factory=dict)


class PaymentContext(ContractModel):
    payment_method: NonEmptyString
    gateway: NonEmptyString | None = None
    payment_id: NonEmptyString | None = None
    merchant_id: NonEmptyString | None = None


class DeviceContext(ContractModel):
    device_id: NonEmptyString | None = None
    fingerprint: NonEmptyString | None = None
    first_seen_at: AwareDateTime | None = None
    is_new: bool | None = None


class IpContext(ContractModel):
    ip_address: IPAddress | None = None
    country_code: Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")] | None = None
    is_vpn: bool | None = None
    is_proxy: bool | None = None
    metadata: dict[str, JsonValue] = Field(default_factory=dict)


class LocationContext(ContractModel):
    country_code: Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")] | None = None
    region: str | None = None
    latitude: float | None = Field(default=None, ge=-90, le=90, allow_inf_nan=False)
    longitude: float | None = Field(default=None, ge=-180, le=180, allow_inf_nan=False)


class TransactionContext(ContractModel):
    customer: CustomerContext | None = None
    payment: PaymentContext
    device: DeviceContext | None = None
    ip: IpContext | None = None
    location: LocationContext | None = None
    metadata: dict[str, JsonValue] = Field(default_factory=dict)


class TransactionRequest(ContractModel):
    tenant_id: NonEmptyString | None = None
    transaction_id: NonEmptyString
    customer_id: NonEmptyString
    amount_minor: int = Field(gt=0, strict=True)
    currency: CurrencyCode
    timestamp: AwareDateTime
    context: TransactionContext


class RiskAssessment(ContractModel):
    transaction_id: NonEmptyString
    tenant_id: NonEmptyString | None = None
    risk_score: int = Field(ge=0, le=100, strict=True)
    risk_level: RiskLevel
    reasons: list[NonEmptyString] = Field(default_factory=list)
    triggered_rule_ids: list[NonEmptyString] = Field(default_factory=list)
    assessed_at: AwareDateTime


class FraudDecision(ContractModel):
    transaction_id: NonEmptyString
    tenant_id: NonEmptyString | None = None
    decision: DecisionType
    risk_assessment: RiskAssessment
    recommended_action: RecommendedAction
    decided_at: AwareDateTime
    correlation_id: NonEmptyString | None = None

    @model_validator(mode="after")
    def assessment_matches_transaction(self) -> Self:
        if self.risk_assessment.transaction_id != self.transaction_id:
            raise ValueError("risk assessment must reference the decision transaction")
        if self.risk_assessment.tenant_id != self.tenant_id:
            raise ValueError("risk assessment must preserve the decision tenant")
        return self


class PaymentAction(ContractModel):
    action_id: NonEmptyString
    transaction_id: NonEmptyString
    action_type: PaymentActionType
    status: PaymentActionStatus
    idempotency_key: NonEmptyString
    correlation_id: NonEmptyString | None = None
    requested_at: AwareDateTime


class PaymentActionResult(ContractModel):
    action: PaymentAction
    outcome: PaymentActionOutcome
    attempts: int = Field(ge=0, strict=True)
    completed_at: AwareDateTime
    started_at: AwareDateTime | None = None
    authorization_id: NonEmptyString | None = None
    authorized_by: NonEmptyString | None = None
    authorized_at: AwareDateTime | None = None
    failure_code: NonEmptyString | None = None
    idempotent_replay: bool = False

    @model_validator(mode="after")
    def result_matches_action_state(self) -> Self:
        if self.outcome is PaymentActionOutcome.SUCCEEDED:
            if (
                self.action.status is not PaymentActionStatus.SUCCEEDED
                or self.attempts < 1
                or self.failure_code is not None
            ):
                raise ValueError("successful result must contain a succeeded action")
        elif self.outcome in (
            PaymentActionOutcome.FAILED,
            PaymentActionOutcome.TIMED_OUT,
        ):
            if (
                self.action.status is not PaymentActionStatus.FAILED
                or self.attempts < 1
                or self.failure_code is None
            ):
                raise ValueError("failed result must contain a failed action")
        elif (
            self.attempts != 0
            or self.started_at is not None
            or self.failure_code is None
            or self.idempotent_replay
        ):
            raise ValueError("unexecuted result must not report attempts")

        if self.attempts > 0 and (
            self.started_at is None
            or self.authorization_id is None
            or self.authorized_by is None
            or self.authorized_at is None
        ):
            raise ValueError("executed result must include authorization and start")
        if (
            self.started_at is not None
            and self.completed_at < self.started_at
        ):
            raise ValueError("completed_at must not precede started_at")
        if (
            self.started_at is not None
            and self.authorized_at is not None
            and self.authorized_at > self.started_at
        ):
            raise ValueError("authorization must predate action execution")
        return self


class AuditEvent(ContractModel):
    audit_id: NonEmptyString
    timestamp: AwareDateTime
    tenant_id: NonEmptyString | None = None
    actor: NonEmptyString | None = None
    action: NonEmptyString
    resource_type: NonEmptyString
    resource_id: NonEmptyString
    result: AuditResult
    request_id: NonEmptyString | None = None
    correlation_id: NonEmptyString | None = None
    metadata: dict[str, JsonValue] = Field(default_factory=dict)


class FraudCase(ContractModel):
    case_id: NonEmptyString
    tenant_id: NonEmptyString | None = None
    transaction_id: NonEmptyString
    risk_assessment: RiskAssessment
    decision: DecisionType
    action: PaymentAction | None = None
    status: FraudCaseStatus
    assigned_to: NonEmptyString | None = None
    evidence: list[JsonValue] = Field(default_factory=list)
    investigation_notes: list[str] = Field(default_factory=list)
    created_at: AwareDateTime
    updated_at: AwareDateTime
    audit_history: list[AuditEvent] = Field(default_factory=list)

    @model_validator(mode="after")
    def related_records_match_transaction(self) -> Self:
        if self.risk_assessment.transaction_id != self.transaction_id:
            raise ValueError("risk assessment must reference the case transaction")
        if (
            self.action is not None
            and self.action.transaction_id != self.transaction_id
        ):
            raise ValueError("payment action must reference the case transaction")
        return self


class FraudCaseCreateRequest(ContractModel):
    """Tenant-neutral case creation data; tenant and audit fields are injected."""

    transaction_id: NonEmptyString
    risk_assessment: RiskAssessment
    decision: DecisionType
    action: PaymentAction | None = None
    evidence: list[JsonValue] = Field(default_factory=list)

    @model_validator(mode="after")
    def related_records_match_transaction(self) -> Self:
        if self.risk_assessment.transaction_id != self.transaction_id:
            raise ValueError("risk assessment must reference the case transaction")
        if (
            self.action is not None
            and self.action.transaction_id != self.transaction_id
        ):
            raise ValueError("payment action must reference the case transaction")
        return self


class FraudCaseStatusUpdateRequest(ContractModel):
    status: FraudCaseStatus


class AlertEvent(ContractModel):
    alert_id: NonEmptyString
    event_type: NonEmptyString
    severity: AlertSeverity
    tenant_id: NonEmptyString | None = None
    transaction_id: NonEmptyString | None = None
    case_id: NonEmptyString | None = None
    title: NonEmptyString
    message: str | None = None
    created_at: AwareDateTime
    correlation_id: NonEmptyString | None = None
    metadata: dict[str, JsonValue] = Field(default_factory=dict)
