from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from fraud_detection.contracts.v1 import (
    DeviceContext,
    IpContext,
    LocationContext,
    PaymentContext,
    TransactionContext,
)
from fraud_detection.domain import Money, Transaction
from fraud_detection.rules import (
    HighTransactionAmountConfig,
    HighTransactionAmountRule,
    MissingCurrencyThresholdError,
    RuleEngine,
    RuleSet,
    build_rule_engine,
)


def build_transaction(
    amount_minor: int = 1000, currency: str = "USD"
) -> Transaction:
    return Transaction(
        transaction_id="txn-1",
        customer_id="customer-1",
        amount=Money(amount_minor=amount_minor, currency=currency),
        occurred_at=datetime(2026, 12, 3, tzinfo=UTC),
    )


def build_context(**context_values: object) -> TransactionContext:
    return TransactionContext(
        payment=PaymentContext(payment_method="card"),
        **context_values,
    )


def build_engine(rule_config: dict[str, object]) -> RuleEngine:
    rule_set = RuleSet.model_validate({"rules": [rule_config]})
    return build_rule_engine(rule_set)


def test_high_amount_rule_matches_currency_threshold() -> None:
    engine = build_engine(
        {
            "rule_id": "R002",
            "thresholds_minor": {"USD": 1000},
            "severity": "HIGH",
            "version": 2,
        }
    )

    evaluation = engine.evaluate(build_transaction(), build_context())

    assert evaluation.transaction_id == "txn-1"
    assert len(evaluation.matches) == 1
    assert evaluation.matches[0].rule_id == "R002"
    assert evaluation.matches[0].description
    assert evaluation.matches[0].severity.value == "HIGH"
    assert evaluation.matches[0].version == 2


def test_high_amount_rule_does_not_match_below_threshold() -> None:
    engine = build_engine(
        {"rule_id": "R002", "thresholds_minor": {"USD": 1001}}
    )

    evaluation = engine.evaluate(build_transaction(), build_context())

    assert evaluation.matches == ()


def test_engine_uses_validated_threshold_snapshot() -> None:
    config = HighTransactionAmountConfig(
        rule_id="R002", thresholds_minor={"USD": 1000}
    )
    engine = RuleEngine([HighTransactionAmountRule(config)])
    config.thresholds_minor["USD"] = 1

    evaluation = engine.evaluate(
        build_transaction(amount_minor=500), build_context()
    )

    assert evaluation.matches == ()


def test_rule_constructor_revalidates_mutated_configuration() -> None:
    config = HighTransactionAmountConfig(
        rule_id="R002", thresholds_minor={"USD": 1000}
    )
    config.thresholds_minor["USD"] = 0

    with pytest.raises(ValidationError):
        HighTransactionAmountRule(config)


def test_rule_configuration_round_trips_as_versioned_json() -> None:
    rule_set = RuleSet.model_validate(
        {
            "schema_version": 1,
            "rules": [
                {"rule_id": "R002", "thresholds_minor": {"USD": 1000}}
            ],
        }
    )

    assert RuleSet.model_validate_json(rule_set.model_dump_json()) == rule_set


def test_disabled_rule_is_not_evaluated() -> None:
    engine = build_engine(
        {
            "rule_id": "R002",
            "enabled": False,
            "thresholds_minor": {"USD": 1},
        }
    )

    assert engine.evaluate(build_transaction(), build_context()).matches == ()


def test_new_device_high_value_rule_requires_both_signals() -> None:
    engine = build_engine(
        {"rule_id": "R006", "thresholds_minor": {"USD": 1000}}
    )

    assert engine.evaluate(build_transaction(), build_context()).matches == ()
    new_device_context = build_context(device=DeviceContext(is_new=True))
    assert len(engine.evaluate(build_transaction(), new_device_context).matches) == 1


def test_country_rule_accepts_location_or_ip_country_context() -> None:
    engine = build_engine({"rule_id": "R014", "country_codes": ["IN"]})
    context = build_context(ip=IpContext(country_code="IN"))

    evaluation = engine.evaluate(build_transaction(), context)

    assert [match.rule_id for match in evaluation.matches] == ["R014"]


def test_suspicious_ip_rule_uses_configured_signals() -> None:
    engine = build_engine(
        {
            "rule_id": "R016",
            "treat_vpn_as_suspicious": False,
            "treat_proxy_as_suspicious": True,
        }
    )

    vpn_only = build_context(ip=IpContext(is_vpn=True))
    proxy = build_context(ip=IpContext(is_proxy=True))

    assert engine.evaluate(build_transaction(), vpn_only).matches == ()
    assert len(engine.evaluate(build_transaction(), proxy).matches) == 1


def test_missing_currency_threshold_fails_explicitly() -> None:
    engine = build_engine(
        {"rule_id": "R002", "thresholds_minor": {"USD": 1000}}
    )

    with pytest.raises(MissingCurrencyThresholdError) as error:
        engine.evaluate(build_transaction(currency="EUR"), build_context())

    assert error.value.currency == "EUR"


@pytest.mark.parametrize(
    "rule_config",
    [
        {"rule_id": "R002", "thresholds_minor": {"USD": 0}},
        {"rule_id": "R002", "thresholds_minor": {"usd": 1000}},
        {
            "rule_id": "R016",
            "treat_vpn_as_suspicious": False,
            "treat_proxy_as_suspicious": False,
        },
        {"rule_id": "R014", "country_codes": ["IN", "IN"]},
        {"rule_id": "R002", "thresholds_minor": {"USD": 1000}, "unknown": True},
    ],
)
def test_invalid_rule_configuration_is_rejected(
    rule_config: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        RuleSet.model_validate({"rules": [rule_config]})


def test_duplicate_rule_ids_are_rejected() -> None:
    rule = HighTransactionAmountConfig(
        rule_id="R002", thresholds_minor={"USD": 1000}
    )

    with pytest.raises(ValueError, match="unique"):
        RuleEngine([HighTransactionAmountRule(rule), HighTransactionAmountRule(rule)])


def test_country_rule_matches_when_either_context_has_risk_country() -> None:
    engine = build_engine({"rule_id": "R014", "country_codes": ["IN"]})
    context = build_context(
        location=LocationContext(country_code="US"),
        ip=IpContext(country_code="IN"),
    )

    assert len(engine.evaluate(build_transaction(), context).matches) == 1
