import pytest
from pydantic import ValidationError

from fraud_detection.domain import RiskAssessment, RiskLevel
from fraud_detection.rules import RuleEvaluation, RuleMatch, RuleSeverity
from fraud_detection.scoring import (
    DuplicateRuleFindingError,
    MissingRuleWeightError,
    RiskScoringConfig,
    WeightedRiskScorer,
)


def build_evaluation(*rule_ids: str) -> RuleEvaluation:
    return RuleEvaluation(
        transaction_id="txn-1",
        matches=tuple(
            RuleMatch(
                rule_id=rule_id,
                name=f"Rule {rule_id}",
                description=f"Description for {rule_id}",
                severity=RuleSeverity.HIGH,
                version=1,
                reason=f"Matched {rule_id}",
            )
            for rule_id in rule_ids
        ),
    )


@pytest.mark.parametrize(
    ("score", "risk_level"),
    [
        (0, RiskLevel.LOW),
        (20, RiskLevel.LOW),
        (21, RiskLevel.MEDIUM),
        (40, RiskLevel.MEDIUM),
        (41, RiskLevel.ELEVATED),
        (60, RiskLevel.ELEVATED),
        (61, RiskLevel.HIGH),
        (80, RiskLevel.HIGH),
        (81, RiskLevel.CRITICAL),
        (100, RiskLevel.CRITICAL),
    ],
)
def test_default_score_boundaries(
    score: int, risk_level: RiskLevel
) -> None:
    scorer = WeightedRiskScorer(
        RiskScoringConfig(rule_weights={"R002": score})
    )

    assessment = scorer.score(build_evaluation("R002"))

    assert assessment.score == score
    assert assessment.risk_level is risk_level


def test_weighted_score_caps_at_100_and_preserves_rule_reasons() -> None:
    scorer = WeightedRiskScorer(
        RiskScoringConfig(rule_weights={"R002": 80, "R006": 50})
    )

    assessment = scorer.score(build_evaluation("R002", "R006"))

    assert assessment.score == 100
    assert assessment.risk_level is RiskLevel.CRITICAL
    assert assessment.triggered_rule_ids == ("R002", "R006")
    assert assessment.reasons == ("Matched R002", "Matched R006")


def test_custom_risk_bands_are_applied() -> None:
    scorer = WeightedRiskScorer(
        RiskScoringConfig(
            rule_weights={"R002": 30},
            low_max=10,
            medium_max=20,
            elevated_max=40,
            high_max=70,
        )
    )

    assessment = scorer.score(build_evaluation("R002"))

    assert assessment.risk_level is RiskLevel.ELEVATED


def test_unconfigured_rule_weight_fails_explicitly() -> None:
    scorer = WeightedRiskScorer(RiskScoringConfig())

    with pytest.raises(MissingRuleWeightError, match="R002"):
        scorer.score(build_evaluation("R002"))


def test_duplicate_rule_findings_cannot_inflate_score() -> None:
    scorer = WeightedRiskScorer(RiskScoringConfig(rule_weights={"R002": 60}))

    with pytest.raises(DuplicateRuleFindingError, match="R002"):
        scorer.score(build_evaluation("R002", "R002"))


@pytest.mark.parametrize(
    "values",
    [
        {"low_max": 20, "medium_max": 20},
        {"low_max": 50, "medium_max": 40},
        {"high_max": 100},
        {"rule_weights": {"R002": 101}},
        {"rule_weights": {"R02": 10}},
    ],
)
def test_invalid_scoring_configuration_is_rejected(
    values: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        RiskScoringConfig.model_validate(values)


def test_empty_findings_produce_zero_low_assessment() -> None:
    scorer = WeightedRiskScorer(RiskScoringConfig())

    assessment = scorer.score(build_evaluation())

    assert assessment == RiskAssessment(
        transaction_id="txn-1",
        score=0,
        risk_level=RiskLevel.LOW,
    )


def test_scorer_uses_a_validated_weight_snapshot() -> None:
    config = RiskScoringConfig(rule_weights={"R002": 25})
    scorer = WeightedRiskScorer(config)
    config.rule_weights["R002"] = 80

    assessment = scorer.score(build_evaluation("R002"))

    assert assessment.score == 25
