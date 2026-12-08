"""Application orchestration for a single transaction analysis request."""

from dataclasses import dataclass

from fraud_detection.application.ports import (
    AnalysisContext,
    SignalEnrichmentPort,
    TransactionAssessmentPort,
)
from fraud_detection.contracts.v1 import FraudDecision, TransactionRequest
from fraud_detection.domain import Money, Transaction


class TransactionAnalysisError(RuntimeError):
    """Raised when an assessment result does not match the request."""


class TenantIdentityMismatch(TransactionAnalysisError):
    """Raised when a request tenant assertion conflicts with authenticated identity."""


@dataclass(frozen=True, slots=True)
class AnalysisOutcome:
    """A decision together with the request as enriched by the agent."""

    decision: FraudDecision
    request: TransactionRequest


class TransactionAnalysisPipeline:
    """Translate the public request to domain values and invoke the assessor."""

    def __init__(
        self,
        assessor: TransactionAssessmentPort,
        enricher: SignalEnrichmentPort | None = None,
    ) -> None:
        self._assessor = assessor
        self._enricher = enricher

    def analyze(
        self,
        request: TransactionRequest,
        *,
        analysis_context: AnalysisContext | None = None,
    ) -> FraudDecision:
        return self.analyze_detailed(
            request, analysis_context=analysis_context
        ).decision

    def analyze_detailed(
        self,
        request: TransactionRequest,
        *,
        analysis_context: AnalysisContext | None = None,
    ) -> AnalysisOutcome:
        if request.tenant_id is not None and (
            analysis_context is None
            or request.tenant_id != analysis_context.tenant_id
        ):
            raise TenantIdentityMismatch(
                "request tenant_id does not match the authenticated tenant"
            )
        tenant_id = (
            analysis_context.tenant_id
            if analysis_context is not None
            else request.tenant_id or "default"
        )
        if self._enricher is not None:
            request = self._enricher.enrich(request, tenant_id)
        transaction = Transaction(
            transaction_id=request.transaction_id,
            customer_id=request.customer_id,
            amount=Money(
                amount_minor=request.amount_minor,
                currency=request.currency,
            ),
            occurred_at=request.timestamp,
        )
        decision = self._assessor.assess(
            transaction,
            request.context,
            analysis_context,
        )
        if decision.transaction_id != transaction.transaction_id:
            raise TransactionAnalysisError(
                "assessment result transaction_id does not match the request"
            )
        if analysis_context is not None and (
            decision.tenant_id != analysis_context.tenant_id
            or decision.correlation_id != analysis_context.correlation_id
        ):
            raise TransactionAnalysisError(
                "assessment result does not preserve tenant and correlation context"
            )
        if self._enricher is not None:
            self._enricher.record(tenant_id, request, decision)
        return AnalysisOutcome(decision=decision, request=request)
