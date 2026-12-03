"""Framework-independent domain value objects for transaction analysis."""

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

_CURRENCY_PATTERN = re.compile(r"^[A-Z]{3}$")


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    ELEVATED = "ELEVATED"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True, slots=True)
class Money:
    """An exact monetary value represented in the currency's minor unit."""

    amount_minor: int
    currency: str

    def __post_init__(self) -> None:
        if isinstance(self.amount_minor, bool) or not isinstance(
            self.amount_minor, int
        ):
            raise TypeError("amount_minor must be an integer")
        if self.amount_minor <= 0:
            raise ValueError("amount_minor must be a positive integer")
        if not _CURRENCY_PATTERN.fullmatch(self.currency):
            raise ValueError("currency must be a three-letter uppercase code")


@dataclass(frozen=True, slots=True)
class Transaction:
    """The minimum transaction facts required by the fraud domain."""

    transaction_id: str
    customer_id: str
    amount: Money
    occurred_at: datetime

    def __post_init__(self) -> None:
        if not self.transaction_id.strip():
            raise ValueError("transaction_id must not be empty")
        if not self.customer_id.strip():
            raise ValueError("customer_id must not be empty")
        if self.occurred_at.tzinfo is None or self.occurred_at.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """A domain risk result, separate from the public v1 wire representation."""

    transaction_id: str
    score: int
    risk_level: RiskLevel
    reasons: tuple[str, ...] = ()
    triggered_rule_ids: tuple[str, ...] = ()
    tenant_id: str | None = None

    def __post_init__(self) -> None:
        if not self.transaction_id.strip():
            raise ValueError("transaction_id must not be empty")
        if isinstance(self.score, bool) or not isinstance(self.score, int):
            raise TypeError("score must be an integer")
        if not 0 <= self.score <= 100:
            raise ValueError("score must be an integer from 0 to 100")
        if not isinstance(self.risk_level, RiskLevel):
            raise TypeError("risk_level must be a RiskLevel")
        if self.tenant_id is not None and not self.tenant_id.strip():
            raise ValueError("tenant_id must not be empty")
