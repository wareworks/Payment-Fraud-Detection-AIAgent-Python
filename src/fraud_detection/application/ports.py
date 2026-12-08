"""Application boundary contracts for transaction analysis."""

from dataclasses import dataclass
from typing import Protocol

from fraud_detection.contracts.v1 import (
    FraudDecision,
    TransactionContext,
    TransactionRequest,
)
from fraud_detection.domain import Transaction


@dataclass(frozen=True, slots=True)
class AnalysisContext:
    """Authenticated per-request identity and correlation metadata."""

    tenant_id: str
    actor: str
    correlation_id: str | None = None
    request_id: str | None = None

    def __post_init__(self) -> None:
        for field_name, value in (
            ("tenant_id", self.tenant_id),
            ("actor", self.actor),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must not be empty")
        for field_name, optional_value in (
            ("correlation_id", self.correlation_id),
            ("request_id", self.request_id),
        ):
            if optional_value is not None and (
                not isinstance(optional_value, str)
                or not optional_value.strip()
                or len(optional_value) > 128
            ):
                raise ValueError(
                    f"{field_name} must be non-empty and at most 128 chars"
                )


class TransactionAssessmentPort(Protocol):
    """Assess one domain transaction using the supplied context snapshot."""

    def assess(
        self,
        transaction: Transaction,
        context: TransactionContext,
        analysis_context: AnalysisContext | None = None,
    ) -> FraudDecision: ...


class SignalEnrichmentPort(Protocol):
    """Derive fraud signals from raw request facts and remember each attempt."""

    def enrich(
        self, request: TransactionRequest, tenant_id: str
    ) -> TransactionRequest: ...

    def record(
        self,
        tenant_id: str,
        request: TransactionRequest,
        decision: FraudDecision,
    ) -> None: ...
