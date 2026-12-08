import pytest
from pydantic import ValidationError

from fraud_detection.domain import RiskAssessment, RiskLevel
from fraud_detection.policy import (
    Decision,
    PolicyConfig,
    PolicyEngine,
    RecommendedAction,
)


@pytest.mark.parametrize(
    ("score", "risk_level", "decision", "action"),
    [
        (0, RiskLevel.LOW, Decision.ALLOW, RecommendedAction.ALLOW),
        (39, RiskLevel.MEDIUM, Decision.ALLOW, RecommendedAction.ALLOW),
        (40, RiskLevel.MEDIUM, Decision.REVIEW, RecommendedAction.MANUAL_REVIEW),
        (60, RiskLevel.ELEVATED, Decision.REVIEW, RecommendedAction.MANUAL_REVIEW),
        (61, RiskLevel.HIGH, Decision.HOLD, RecommendedAction.HOLD_PAYMENT),
        (80, RiskLevel.HIGH, Decision.HOLD, RecommendedAction.HOLD_PAYMENT),
        (81, RiskLevel.CRITICAL, Decision.BLOCK, RecommendedAction.BLOCK_PAYMENT),
        (100, RiskLevel.CRITICAL, Decision.BLOCK, RecommendedAction.BLOCK_PAYMENT),
    ],
)
def test_default_policy_boundaries(
    score: int,
    risk_level: RiskLevel,
    decision: Decision,
    action: RecommendedAction,
) -> None:
    policy = PolicyEngine(PolicyConfig())
    assessment = RiskAssessment(
        transaction_id="txn-1",
        score=score,
        risk_level=risk_level,
    )

    result = policy.decide(assessment)

    assert result.decision is decision
    assert result.recommended_action is action
    assert result.risk_assessment is assessment


def test_policy_thresholds_are_configurable() -> None:
    policy = PolicyEngine(PolicyConfig(allow_max=10, review_max=30, hold_max=50))
    assessment = RiskAssessment(
        transaction_id="txn-1",
        score=51,
        risk_level=RiskLevel.MEDIUM,
    )

    assert policy.decide(assessment).decision is Decision.BLOCK


@pytest.mark.parametrize(
    "values",
    [
        {"allow_max": 40, "review_max": 40, "hold_max": 80},
        {"allow_max": 60, "review_max": 50, "hold_max": 80},
        {"hold_max": 100},
        {"unknown": True},
    ],
)
def test_invalid_policy_configuration_is_rejected(
    values: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        PolicyConfig.model_validate(values)
