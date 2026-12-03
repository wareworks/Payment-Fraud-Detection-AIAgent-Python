"""Configurable, deterministic fraud rules."""

from fraud_detection.rules.builtin import (
    HighRiskCountryRule,
    HighTransactionAmountRule,
    MissingCurrencyThresholdError,
    NewDeviceHighValueRule,
    SuspiciousIpRule,
    build_rule_engine,
)
from fraud_detection.rules.config import (
    HighRiskCountryConfig,
    HighTransactionAmountConfig,
    NewDeviceHighValueConfig,
    RuleConfiguration,
    RuleSet,
    RuleSeverity,
    SuspiciousIpConfig,
)
from fraud_detection.rules.engine import FraudRule, RuleEngine
from fraud_detection.rules.models import RuleEvaluation, RuleMatch

__all__ = [
    "FraudRule",
    "HighRiskCountryConfig",
    "HighRiskCountryRule",
    "HighTransactionAmountConfig",
    "HighTransactionAmountRule",
    "MissingCurrencyThresholdError",
    "NewDeviceHighValueConfig",
    "NewDeviceHighValueRule",
    "RuleConfiguration",
    "RuleEngine",
    "RuleEvaluation",
    "RuleMatch",
    "RuleSeverity",
    "RuleSet",
    "SuspiciousIpConfig",
    "SuspiciousIpRule",
    "build_rule_engine",
]
