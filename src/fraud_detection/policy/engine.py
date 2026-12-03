"""Risk-based policy service; recommends decisions without executing actions."""

from typing import Protocol

from fraud_detection.domain import RiskAssessment
from fraud_detection.policy.config import PolicyConfig
from fraud_detection.policy.models import Decision, PolicyDecision, RecommendedAction


class DecisionPolicy(Protocol):
    def decide(self, assessment: RiskAssessment) -> PolicyDecision: ...


class PolicyEngine:
    """Map risk scores to configurable outcomes and action recommendations."""

    def __init__(self, config: PolicyConfig) -> None:
        self._config = PolicyConfig.model_validate(config.model_dump())

    def decide(self, assessment: RiskAssessment) -> PolicyDecision:
        score = assessment.score
        if score <= self._config.allow_max:
            decision = Decision.ALLOW
            action = RecommendedAction.ALLOW
        elif score <= self._config.review_max:
            decision = Decision.REVIEW
            action = RecommendedAction.MANUAL_REVIEW
        elif score <= self._config.hold_max:
            decision = Decision.HOLD
            action = RecommendedAction.HOLD_PAYMENT
        else:
            decision = Decision.BLOCK
            action = RecommendedAction.BLOCK_PAYMENT
        return PolicyDecision(
            decision=decision,
            recommended_action=action,
            risk_assessment=assessment,
        )
