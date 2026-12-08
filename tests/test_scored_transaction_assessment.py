from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import pytest

from fraud_detection.application import (
    AnalysisContext,
    AssessmentComponents,
    AssessmentCorrelationError,
    RuleBasedTransactionAssessor,
    TenantAssessmentConfigurationError,
    TransactionAnalysisPipeline,
)
from fraud_detection.contracts.v1 import (
    DecisionType,
    FraudDecision,
    RecommendedAction,
    TransactionRequest,
)
from fraud_detection.contracts.v1 import (
    RiskLevel as ContractRiskLevel,
)
from fraud_detection.domain import Money, RiskAssessment, RiskLevel, Transaction
from fraud_detection.policy import (
    Decision,
    PolicyConfig,
    PolicyDecision,
    PolicyEngine,
)
from fraud_detection.policy import (
    RecommendedAction as DomainRecommendedAction,
)
from fraud_detection.rules import RuleEngine, RuleSet, build_rule_engine
from fraud_detection.scoring import RiskScoringConfig, WeightedRiskScorer


def test_pipeline_composes_rules_scoring_and_policy_without_action_execution() -> None:
    request = TransactionRequest.model_validate(
        {
            "transaction_id": "txn-1",
            "customer_id": "customer-1",
            "amount_minor": 12500,
            "currency": "USD",
            "timestamp": "2026-12-03T12:00:00Z",
            "context": {
                "payment": {"payment_method": "card", "gateway": "mock"},
                "device": {"is_new": True},
            },
        }
    )
    rule_engine = build_rule_engine(
        RuleSet.model_validate(
            {
                "rules": [
                    {"rule_id": "R002", "thresholds_minor": {"USD": 10000}},
                    {"rule_id": "R006", "thresholds_minor": {"USD": 10000}},
                ]
            }
        )
    )
    scorer = WeightedRiskScorer(
        RiskScoringConfig(rule_weights={"R002": 45, "R006": 40})
    )
    policy = PolicyEngine(PolicyConfig())
    timestamp = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
    assessor = RuleBasedTransactionAssessor(
        rule_engine,
        scorer,
        policy,
        clock=lambda: timestamp,
    )

    decision = TransactionAnalysisPipeline(assessor).analyze(request)

    assert decision.transaction_id == "txn-1"
    assert decision.decision is DecisionType.BLOCK
    assert decision.recommended_action is RecommendedAction.BLOCK_PAYMENT
    assert decision.risk_assessment.risk_score == 85
    assert decision.risk_assessment.risk_level is ContractRiskLevel.CRITICAL
    assert decision.risk_assessment.triggered_rule_ids == ["R002", "R006"]
    assert decision.risk_assessment.assessed_at == timestamp
    assert decision.decided_at == timestamp


def test_tenant_components_are_selected_per_request_without_shared_state() -> None:
    def components(threshold_minor: int, weight: int) -> AssessmentComponents:
        rule_engine = build_rule_engine(
            RuleSet.model_validate(
                {
                    "rules": [
                        {
                            "rule_id": "R002",
                            "thresholds_minor": {"USD": threshold_minor},
                        }
                    ]
                }
            )
        )
        scorer = WeightedRiskScorer(
            RiskScoringConfig(rule_weights={"R002": weight})
        )
        return AssessmentComponents(
            rule_engine=rule_engine,
            risk_scorer=scorer,
            policy=PolicyEngine(PolicyConfig()),
        )

    tenant_a = components(threshold_minor=10_000, weight=85)
    tenant_b = components(threshold_minor=20_000, weight=85)
    assessor = RuleBasedTransactionAssessor(
        tenant_a.rule_engine,
        tenant_a.risk_scorer,
        tenant_a.policy,
        tenant_components={"tenant-a": tenant_a, "tenant-b": tenant_b},
    )
    pipeline = TransactionAnalysisPipeline(assessor)
    request = TransactionRequest.model_validate(
        {
            "transaction_id": "txn-shared",
            "customer_id": "customer-synthetic",
            "amount_minor": 12_500,
            "currency": "USD",
            "timestamp": "2026-12-03T12:00:00Z",
            "context": {"payment": {"payment_method": "mock"}},
        }
    )
    contexts = {
        "tenant-a": AnalysisContext(
            tenant_id="tenant-a",
            actor="service-a",
            correlation_id="corr-a",
        ),
        "tenant-b": AnalysisContext(
            tenant_id="tenant-b",
            actor="service-b",
            correlation_id="corr-b",
        ),
    }

    def analyze(tenant_id: str) -> FraudDecision:
        return pipeline.analyze(
            request,
            analysis_context=contexts[tenant_id],
        )

    tenant_ids = ["tenant-a", "tenant-b"] * 8
    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(analyze, tenant_ids))

    for tenant_id, decision in zip(tenant_ids, decisions, strict=True):
        assert decision.tenant_id == tenant_id
        assert decision.risk_assessment.tenant_id == tenant_id
        assert decision.correlation_id == f"corr-{tenant_id[-1]}"
        if tenant_id == "tenant-a":
            assert decision.risk_assessment.triggered_rule_ids == ["R002"]
            assert decision.risk_assessment.risk_score == 85
            assert decision.decision is DecisionType.BLOCK
        else:
            assert decision.risk_assessment.triggered_rule_ids == []
            assert decision.risk_assessment.risk_score == 0
            assert decision.decision is DecisionType.ALLOW


def test_assessor_fails_closed_for_tenant_without_component_configuration() -> None:
    rule_engine = RuleEngine(())
    assessor = RuleBasedTransactionAssessor(
        rule_engine,
        WeightedRiskScorer(RiskScoringConfig(rule_weights={})),
        PolicyEngine(PolicyConfig()),
    )
    request = TransactionRequest.model_validate(
        {
            "transaction_id": "txn-1",
            "customer_id": "customer-1",
            "amount_minor": 1,
            "currency": "USD",
            "timestamp": "2026-12-03T12:00:00Z",
            "context": {"payment": {"payment_method": "mock"}},
        }
    )
    context = AnalysisContext(tenant_id="tenant-unknown", actor="service")

    with pytest.raises(TenantAssessmentConfigurationError):
        TransactionAnalysisPipeline(assessor).analyze(
            request,
            analysis_context=context,
        )


def test_assessor_rejects_policy_result_that_changes_scored_assessment() -> None:
    transaction = Transaction(
        transaction_id="txn-1",
        customer_id="customer-1",
        amount=Money(amount_minor=12500, currency="USD"),
        occurred_at=datetime(2026, 12, 3, 12, 0, tzinfo=UTC),
    )
    context = TransactionRequest.model_validate(
        {
            "transaction_id": "txn-1",
            "customer_id": "customer-1",
            "amount_minor": 12500,
            "currency": "USD",
            "timestamp": "2026-12-03T12:00:00Z",
            "context": {"payment": {"payment_method": "card"}},
        }
    ).context
    rule_engine = build_rule_engine(
        RuleSet.model_validate(
            {
                "rules": [
                    {"rule_id": "R002", "thresholds_minor": {"USD": 10000}}
                ]
            }
        )
    )

    class AlteringPolicy:
        def decide(self, assessment: RiskAssessment) -> PolicyDecision:
            altered = RiskAssessment(
                transaction_id=assessment.transaction_id,
                score=0,
                risk_level=RiskLevel.LOW,
            )
            return PolicyDecision(
                decision=Decision.ALLOW,
                recommended_action=DomainRecommendedAction.ALLOW,
                risk_assessment=altered,
            )

    assessor = RuleBasedTransactionAssessor(
        rule_engine,
        WeightedRiskScorer(RiskScoringConfig(rule_weights={"R002": 80})),
        AlteringPolicy(),
    )

    with pytest.raises(
        AssessmentCorrelationError, match="preserve the matching risk assessment"
    ):
        assessor.assess(transaction, context)
