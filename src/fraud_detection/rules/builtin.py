"""Initial configurable rules based only on request and supplied context data."""

from fraud_detection.contracts.v1 import TransactionContext
from fraud_detection.domain import Transaction
from fraud_detection.rules.config import (
    HighRiskCountryConfig,
    HighTransactionAmountConfig,
    NewDeviceHighValueConfig,
    RuleConfig,
    RuleConfiguration,
    RuleSet,
    SuspiciousIpConfig,
)
from fraud_detection.rules.engine import FraudRule, RuleEngine
from fraud_detection.rules.models import RuleMatch


class MissingCurrencyThresholdError(ValueError):
    def __init__(self, rule_id: str, currency: str) -> None:
        super().__init__(
            f"rule {rule_id} has no configured threshold for {currency}"
        )
        self.rule_id = rule_id
        self.currency = currency


class HighTransactionAmountRule:
    config: HighTransactionAmountConfig
    name = "Abnormally high transaction amount"
    description = "Flags transactions at or above a configured per-currency amount."

    def __init__(self, config: HighTransactionAmountConfig) -> None:
        self.config = HighTransactionAmountConfig.model_validate(config.model_dump())
        self._thresholds_minor = dict(self.config.thresholds_minor)

    def evaluate(
        self, transaction: Transaction, context: TransactionContext
    ) -> RuleMatch | None:
        del context
        threshold = self._thresholds_minor.get(transaction.amount.currency)
        if threshold is None:
            raise MissingCurrencyThresholdError(
                self.config.rule_id, transaction.amount.currency
            )
        if transaction.amount.amount_minor < threshold:
            return None
        return _match(
            self.config,
            self.name,
            self.description,
            "Transaction amount meets or exceeds the configured threshold.",
        )


class NewDeviceHighValueRule:
    config: NewDeviceHighValueConfig
    name = "New device with high-value transaction"
    description = (
        "Flags high-value transactions submitted from a newly observed device."
    )

    def __init__(self, config: NewDeviceHighValueConfig) -> None:
        self.config = NewDeviceHighValueConfig.model_validate(config.model_dump())
        self._thresholds_minor = dict(self.config.thresholds_minor)

    def evaluate(
        self, transaction: Transaction, context: TransactionContext
    ) -> RuleMatch | None:
        threshold = self._thresholds_minor.get(transaction.amount.currency)
        if threshold is None:
            raise MissingCurrencyThresholdError(
                self.config.rule_id, transaction.amount.currency
            )
        if (
            context.device is None
            or context.device.is_new is not True
            or transaction.amount.amount_minor < threshold
        ):
            return None
        return _match(
            self.config,
            self.name,
            self.description,
            (
                "A new device was supplied for a transaction at or above "
                "the configured threshold."
            ),
        )


class HighRiskCountryRule:
    config: HighRiskCountryConfig
    name = "High-risk country"
    description = "Flags transactions from configured country codes."

    def __init__(self, config: HighRiskCountryConfig) -> None:
        self.config = HighRiskCountryConfig.model_validate(config.model_dump())
        self._country_codes = frozenset(self.config.country_codes)

    def evaluate(
        self, transaction: Transaction, context: TransactionContext
    ) -> RuleMatch | None:
        del transaction
        countries = (
            context.location.country_code if context.location else None,
            context.ip.country_code if context.ip else None,
        )
        if not any(country in self._country_codes for country in countries):
            return None
        return _match(
            self.config,
            self.name,
            self.description,
            "Transaction location matches a configured high-risk country.",
        )


class SuspiciousIpRule:
    config: SuspiciousIpConfig
    name = "VPN or proxy IP"
    description = "Flags IP context marked as a configured VPN or proxy signal."

    def __init__(self, config: SuspiciousIpConfig) -> None:
        self.config = SuspiciousIpConfig.model_validate(config.model_dump())

    def evaluate(
        self, transaction: Transaction, context: TransactionContext
    ) -> RuleMatch | None:
        del transaction
        ip_context = context.ip
        if ip_context is None:
            return None
        vpn_match = (
            self.config.treat_vpn_as_suspicious and ip_context.is_vpn is True
        )
        proxy_match = (
            self.config.treat_proxy_as_suspicious and ip_context.is_proxy is True
        )
        if not vpn_match and not proxy_match:
            return None
        return _match(
            self.config,
            self.name,
            self.description,
            "Supplied IP context is marked as a configured VPN or proxy signal.",
        )


def build_rule_engine(rule_set: RuleSet) -> RuleEngine:
    rules = [_build_rule(config) for config in rule_set.rules]
    return RuleEngine(rules)


def _build_rule(config: RuleConfiguration) -> FraudRule:
    if isinstance(config, HighTransactionAmountConfig):
        return HighTransactionAmountRule(config)
    if isinstance(config, NewDeviceHighValueConfig):
        return NewDeviceHighValueRule(config)
    if isinstance(config, HighRiskCountryConfig):
        return HighRiskCountryRule(config)
    if isinstance(config, SuspiciousIpConfig):
        return SuspiciousIpRule(config)
    raise TypeError(f"unsupported rule configuration: {type(config).__name__}")


def _match(
    config: RuleConfig, name: str, description: str, reason: str
) -> RuleMatch:
    return RuleMatch(
        rule_id=config.rule_id,
        name=name,
        description=description,
        severity=config.severity,
        version=config.version,
        reason=reason,
    )
