"""Composition of rule evaluation, risk scoring, and decision policy."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from types import MappingProxyType

from fraud_detection.application.ports import AnalysisContext
from fraud_detection.contracts.v1 import (
    DecisionType as ContractDecision,
)
from fraud_detection.contracts.v1 import (
    FraudDecision,
    TransactionContext,
)
from fraud_detection.contracts.v1 import (
    RecommendedAction as ContractRecommendedAction,
)
from fraud_detection.contracts.v1 import (
    RiskAssessment as ContractRiskAssessment,
)
from fraud_detection.contracts.v1 import (
    RiskLevel as ContractRiskLevel,
)
from fraud_detection.domain import Transaction
from fraud_detection.policy import DecisionPolicy
from fraud_detection.rules import RuleEngine
from fraud_detection.scoring import RiskScorer


class AssessmentCorrelationError(RuntimeError):
    """Raised when a scoring or policy component returns another transaction."""


class TenantAssessmentConfigurationError(RuntimeError):
    """Raised when a tenant has no isolated rule/scoring/policy configuration."""


@dataclass(frozen=True, slots=True)
class AssessmentComponents:
    """The complete immutable-by-convention assessment stack for one tenant."""

    rule_engine: RuleEngine
    risk_scorer: RiskScorer
    policy: DecisionPolicy


class RuleBasedTransactionAssessor:
    """Run rules, scoring, and policy, then map their result to the v1 contract."""

    def __init__(
        self,
        rule_engine: RuleEngine,
        risk_scorer: RiskScorer,
        policy: DecisionPolicy,
        clock: Callable[[], datetime] | None = None,
        *,
        tenant_components: Mapping[str, AssessmentComponents] | None = None,
        allow_shared_components: bool = False,
    ) -> None:
        if not isinstance(allow_shared_components, bool):
            raise TypeError("allow_shared_components must be a boolean")
        tenant_component_map = dict(tenant_components or {})
        if any(not tenant_id.strip() for tenant_id in tenant_component_map):
            raise ValueError("tenant component keys must not be empty")
        self._rule_engine = rule_engine
        self._risk_scorer = risk_scorer
        self._policy = policy
        self._tenant_components = MappingProxyType(tenant_component_map)
        self._allow_shared_components = allow_shared_components
        self._clock = clock or (lambda: datetime.now(UTC))

    def assess(
        self,
        transaction: Transaction,
        context: TransactionContext,
        analysis_context: AnalysisContext | None = None,
    ) -> FraudDecision:
        components = self._components_for(analysis_context)
        rule_evaluation = components.rule_engine.evaluate(transaction, context)
        assessment = components.risk_scorer.score(rule_evaluation)
        if assessment.transaction_id != transaction.transaction_id:
            raise AssessmentCorrelationError(
                "risk assessment transaction_id does not match the request"
            )
        if analysis_context is not None:
            if assessment.tenant_id not in (None, analysis_context.tenant_id):
                raise AssessmentCorrelationError(
                    "risk assessment tenant_id does not match the request"
                )
            assessment = replace(
                assessment,
                tenant_id=analysis_context.tenant_id,
            )

        policy_decision = components.policy.decide(assessment)
        if (
            policy_decision.transaction_id != transaction.transaction_id
            or policy_decision.risk_assessment != assessment
        ):
            raise AssessmentCorrelationError(
                "policy decision must preserve the matching risk assessment"
            )

        assessed_at = self._clock()
        contract_assessment = ContractRiskAssessment(
            transaction_id=assessment.transaction_id,
            tenant_id=assessment.tenant_id,
            risk_score=assessment.score,
            risk_level=ContractRiskLevel(assessment.risk_level.value),
            reasons=list(assessment.reasons),
            triggered_rule_ids=list(assessment.triggered_rule_ids),
            assessed_at=assessed_at,
        )
        return FraudDecision(
            transaction_id=transaction.transaction_id,
            tenant_id=assessment.tenant_id,
            decision=ContractDecision(policy_decision.decision.value),
            risk_assessment=contract_assessment,
            recommended_action=ContractRecommendedAction(
                policy_decision.recommended_action.value
            ),
            decided_at=assessed_at,
            correlation_id=(
                analysis_context.correlation_id
                if analysis_context is not None
                else None
            ),
        )

    def _components_for(
        self, analysis_context: AnalysisContext | None
    ) -> AssessmentComponents:
        if analysis_context is None:
            return AssessmentComponents(
                self._rule_engine,
                self._risk_scorer,
                self._policy,
            )
        components = self._tenant_components.get(analysis_context.tenant_id)
        if components is not None:
            return components
        if self._allow_shared_components:
            return AssessmentComponents(
                self._rule_engine,
                self._risk_scorer,
                self._policy,
            )
        raise TenantAssessmentConfigurationError(
            "tenant assessment configuration is not available"
        )
