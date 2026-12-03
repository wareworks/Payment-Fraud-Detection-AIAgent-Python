from dataclasses import FrozenInstanceError
from datetime import datetime

import pytest

from fraud_detection.domain import Money, RiskAssessment, RiskLevel, Transaction


def test_money_uses_integer_minor_units_and_is_immutable() -> None:
    money = Money(amount_minor=1250, currency="USD")

    assert money.amount_minor == 1250
    with pytest.raises(FrozenInstanceError):
        money.amount_minor = 1500  # type: ignore[misc]


@pytest.mark.parametrize(
    ("amount_minor", "currency", "error"),
    [
        (0, "USD", ValueError),
        (100, "usd", ValueError),
        (True, "USD", TypeError),
    ],
)
def test_money_rejects_invalid_values(
    amount_minor: int, currency: str, error: type[Exception]
) -> None:
    with pytest.raises(error):
        Money(amount_minor=amount_minor, currency=currency)


def test_transaction_requires_timezone_aware_timestamp() -> None:
    with pytest.raises(ValueError, match="timezone"):
        Transaction(
            transaction_id="txn-1",
            customer_id="customer-1",
            amount=Money(amount_minor=100, currency="USD"),
            occurred_at=datetime(2026, 12, 3),
        )


def test_risk_assessment_rejects_out_of_range_score() -> None:
    with pytest.raises(ValueError, match="0 to 100"):
        RiskAssessment(
            transaction_id="txn-1",
            score=101,
            risk_level=RiskLevel.CRITICAL,
        )
