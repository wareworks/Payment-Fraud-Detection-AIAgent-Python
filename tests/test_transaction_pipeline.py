from datetime import UTC, datetime

import pytest

from fraud_detection.application import (
    AnalysisContext,
    TenantIdentityMismatch,
    TransactionAnalysisError,
    TransactionAnalysisPipeline,
)
from fraud_detection.contracts.v1 import (
    DecisionType,
    FraudDecision,
    RecommendedAction,
    RiskAssessment,
    RiskLevel,
    TransactionContext,
    TransactionRequest,
)
from fraud_detection.domain import Money, Transaction


def build_request() -> TransactionRequest:
    return TransactionRequest.model_validate(
        {
            "transaction_id": "txn-1",
            "customer_id": "customer-1",
            "amount_minor": 12500,
            "currency": "USD",
            "timestamp": "2026-12-03T12:00:00Z",
            "context": {
                "payment": {"payment_method": "card", "gateway": "mock"},
                "device": {"device_id": "device-token", "is_new": True},
            },
        }
    )


def build_decision(
    transaction_id: str = "txn-1",
) -> FraudDecision:
    return FraudDecision(
        transaction_id=transaction_id,
        decision=DecisionType.REVIEW,
        risk_assessment=RiskAssessment(
            transaction_id=transaction_id,
            risk_score=45,
            risk_level=RiskLevel.ELEVATED,
            reasons=["Assessment port test result"],
            assessed_at=datetime(2026, 12, 3, 12, 0, tzinfo=UTC),
        ),
        recommended_action=RecommendedAction.MANUAL_REVIEW,
        decided_at=datetime(2026, 12, 3, 12, 0, tzinfo=UTC),
    )


class RecordingAssessor:
    def __init__(self, decision: FraudDecision) -> None:
        self.decision = decision
        self.transaction: Transaction | None = None
        self.context: TransactionContext | None = None
        self.analysis_context: AnalysisContext | None = None

    def assess(
        self,
        transaction: Transaction,
        context: TransactionContext,
        analysis_context: AnalysisContext | None = None,
    ) -> FraudDecision:
        self.transaction = transaction
        self.context = context
        self.analysis_context = analysis_context
        if analysis_context is not None:
            risk_assessment = self.decision.risk_assessment.model_copy(
                update={"tenant_id": analysis_context.tenant_id}
            )
            return self.decision.model_copy(
                update={
                    "tenant_id": analysis_context.tenant_id,
                    "correlation_id": analysis_context.correlation_id,
                    "risk_assessment": risk_assessment,
                }
            )
        return self.decision


def test_pipeline_maps_request_and_returns_assessor_decision() -> None:
    request = build_request()
    assessor = RecordingAssessor(build_decision())

    decision = TransactionAnalysisPipeline(assessor).analyze(request)

    assert assessor.transaction == Transaction(
        transaction_id="txn-1",
        customer_id="customer-1",
        amount=Money(amount_minor=12500, currency="USD"),
        occurred_at=datetime(2026, 12, 3, 12, 0, tzinfo=UTC),
    )
    assert assessor.context is request.context
    assert decision is assessor.decision


def test_pipeline_rejects_assessor_decision_for_another_transaction() -> None:
    assessor = RecordingAssessor(build_decision(transaction_id="txn-other"))

    with pytest.raises(TransactionAnalysisError, match="does not match"):
        TransactionAnalysisPipeline(assessor).analyze(build_request())


def test_pipeline_passes_context_and_rejects_tenant_assertion_mismatch() -> None:
    request = build_request().model_copy(update={"tenant_id": "tenant-a"})
    context = AnalysisContext(
        tenant_id="tenant-a",
        actor="tenant-a-service",
        correlation_id="corr-a",
        request_id="request-a",
    )
    assessor = RecordingAssessor(build_decision())

    decision = TransactionAnalysisPipeline(assessor).analyze(
        request,
        analysis_context=context,
    )

    assert assessor.analysis_context == context
    assert decision.tenant_id == "tenant-a"
    assert decision.risk_assessment.tenant_id == "tenant-a"
    assert decision.correlation_id == "corr-a"

    mismatch = build_request().model_copy(update={"tenant_id": "tenant-b"})
    with pytest.raises(TenantIdentityMismatch):
        TransactionAnalysisPipeline(assessor).analyze(
            mismatch,
            analysis_context=context,
        )


def test_pipeline_propagates_assessment_port_errors() -> None:
    class FailingAssessor:
        def assess(
            self,
            transaction: Transaction,
            context: TransactionContext,
            analysis_context: AnalysisContext | None = None,
        ) -> FraudDecision:
            del analysis_context
            raise RuntimeError("assessment unavailable")

    with pytest.raises(RuntimeError, match="assessment unavailable"):
        TransactionAnalysisPipeline(FailingAssessor()).analyze(build_request())
