"""Separable risk-scoring service and its weighted implementation."""

from typing import Protocol

from fraud_detection.domain import RiskAssessment, RiskLevel
from fraud_detection.rules.models import RuleEvaluation
from fraud_detection.scoring.config import RiskScoringConfig


class RiskScoringError(ValueError):
    """Raised when rule findings cannot be scored unambiguously."""


class MissingRuleWeightError(RiskScoringError):
    def __init__(self, rule_id: str) -> None:
        super().__init__(f"no risk weight configured for matched rule {rule_id}")
        self.rule_id = rule_id


class DuplicateRuleFindingError(RiskScoringError):
    def __init__(self, rule_id: str) -> None:
        super().__init__(f"duplicate finding for rule {rule_id}")
        self.rule_id = rule_id


class RiskScorer(Protocol):
    def score(self, evaluation: RuleEvaluation) -> RiskAssessment: ...


class WeightedRiskScorer:
    """Sum configured rule weights, capped at 100, then assign a risk band."""

    def __init__(self, config: RiskScoringConfig) -> None:
        self._config = RiskScoringConfig.model_validate(config.model_dump())
        self._rule_weights = dict(self._config.rule_weights)

    def score(self, evaluation: RuleEvaluation) -> RiskAssessment:
        seen_rule_ids: set[str] = set()
        total = 0
        for finding in evaluation.matches:
            if finding.rule_id in seen_rule_ids:
                raise DuplicateRuleFindingError(finding.rule_id)
            seen_rule_ids.add(finding.rule_id)
            try:
                total += self._rule_weights[finding.rule_id]
            except KeyError as error:
                raise MissingRuleWeightError(finding.rule_id) from error

        score = min(100, total)
        return RiskAssessment(
            transaction_id=evaluation.transaction_id,
            score=score,
            risk_level=self._risk_level(score),
            reasons=tuple(finding.reason for finding in evaluation.matches),
            triggered_rule_ids=tuple(
                finding.rule_id for finding in evaluation.matches
            ),
        )

    def _risk_level(self, score: int) -> RiskLevel:
        if score <= self._config.low_max:
            return RiskLevel.LOW
        if score <= self._config.medium_max:
            return RiskLevel.MEDIUM
        if score <= self._config.elevated_max:
            return RiskLevel.ELEVATED
        if score <= self._config.high_max:
            return RiskLevel.HIGH
        return RiskLevel.CRITICAL
