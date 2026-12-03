"""Immutable outcomes produced by deterministic rule evaluation."""

from dataclasses import dataclass

from fraud_detection.rules.config import RuleSeverity


@dataclass(frozen=True, slots=True)
class RuleMatch:
    rule_id: str
    name: str
    description: str
    severity: RuleSeverity
    version: int
    reason: str


@dataclass(frozen=True, slots=True)
class RuleEvaluation:
    transaction_id: str
    matches: tuple[RuleMatch, ...]
