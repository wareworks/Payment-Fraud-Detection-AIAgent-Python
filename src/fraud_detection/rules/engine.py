"""Framework- and infrastructure-independent fraud rule evaluation."""

from collections.abc import Iterable
from typing import Protocol

from fraud_detection.contracts.v1 import TransactionContext
from fraud_detection.domain import Transaction
from fraud_detection.rules.config import RuleConfig
from fraud_detection.rules.models import RuleEvaluation, RuleMatch


class FraudRule(Protocol):
    @property
    def config(self) -> RuleConfig: ...

    def evaluate(
        self, transaction: Transaction, context: TransactionContext
    ) -> RuleMatch | None: ...


class RuleEngine:
    def __init__(self, rules: Iterable[FraudRule]) -> None:
        self._rules = tuple(rules)
        rule_ids = [rule.config.rule_id for rule in self._rules]
        if len(rule_ids) != len(set(rule_ids)):
            raise ValueError("rule_ids must be unique")

    def evaluate(
        self, transaction: Transaction, context: TransactionContext
    ) -> RuleEvaluation:
        matches: list[RuleMatch] = []
        for rule in self._rules:
            if not rule.config.enabled:
                continue
            match = rule.evaluate(transaction, context)
            if match is not None:
                matches.append(match)
        return RuleEvaluation(
            transaction_id=transaction.transaction_id,
            matches=tuple(matches),
        )
