"""Configurable, deterministic fraud rules."""

from fraud_detection.rules.builtin import (
    AmountAnomalyRule,
    GeoMismatchRule,
    HighRiskCountryRule,
    HighTransactionAmountRule,
    MissingCurrencyThresholdError,
    NewDeviceHighValueRule,
    SuspiciousIpRule,
    VelocityRule,
    build_rule_engine,
)
from fraud_detection.rules.config import (
    AmountAnomalyConfig,
    GeoMismatchConfig,
    HighRiskCountryConfig,
    HighTransactionAmountConfig,
    NewDeviceHighValueConfig,
    RuleConfiguration,
    RuleSet,
    RuleSeverity,
    SuspiciousIpConfig,
    VelocityConfig,
)
from fraud_detection.rules.engine import FraudRule, RuleEngine
from fraud_detection.rules.models import RuleEvaluation, RuleMatch

__all__ = [
    "AmountAnomalyConfig",
    "AmountAnomalyRule",
    "GeoMismatchConfig",
    "GeoMismatchRule",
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
    "VelocityConfig",
    "VelocityRule",
    "build_rule_engine",
]
