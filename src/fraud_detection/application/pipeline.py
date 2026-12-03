"""Application orchestration for a single transaction analysis request."""

from fraud_detection.application.ports import (
    AnalysisContext,
    TransactionAssessmentPort,
)
from fraud_detection.contracts.v1 import FraudDecision, TransactionRequest
from fraud_detection.domain import Money, Transaction


class TransactionAnalysisError(RuntimeError):
    """Raised when an assessment result does not match the request."""


class TenantIdentityMismatch(TransactionAnalysisError):
    """Raised when a request tenant assertion conflicts with authenticated identity."""


class TransactionAnalysisPipeline:
    """Translate the public request to domain values and invoke the assessor."""

    def __init__(self, assessor: TransactionAssessmentPort) -> None:
        self._assessor = assessor

    def analyze(
        self,
        request: TransactionRequest,
        *,
        analysis_context: AnalysisContext | None = None,
    ) -> FraudDecision:
        if request.tenant_id is not None and (
            analysis_context is None
            or request.tenant_id != analysis_context.tenant_id
        ):
            raise TenantIdentityMismatch(
                "request tenant_id does not match the authenticated tenant"
            )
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
        return decision
