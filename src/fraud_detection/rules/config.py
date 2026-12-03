"""Validated configuration models for built-in fraud rules."""

from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
    field_validator,
    model_validator,
)

type CurrencyCode = Annotated[str, StringConstraints(pattern=r"^[A-Z]{3}$")]
type CountryCode = Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")]
type PositiveMinorUnits = Annotated[int, Field(gt=0, strict=True)]
type CurrencyThresholds = dict[CurrencyCode, PositiveMinorUnits]


class RuleSeverity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RuleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str
    enabled: StrictBool = True
    severity: RuleSeverity = RuleSeverity.MEDIUM
    version: int = Field(default=1, ge=1, strict=True)


class HighTransactionAmountConfig(RuleConfig):
    rule_id: Literal["R002"]
    thresholds_minor: CurrencyThresholds = Field(min_length=1)


class NewDeviceHighValueConfig(RuleConfig):
    rule_id: Literal["R006"]
    thresholds_minor: CurrencyThresholds = Field(min_length=1)


class HighRiskCountryConfig(RuleConfig):
    rule_id: Literal["R014"]
    country_codes: list[CountryCode] = Field(min_length=1)

    @field_validator("country_codes")
    @classmethod
    def country_codes_must_be_unique(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("country_codes must not contain duplicates")
        return value


class SuspiciousIpConfig(RuleConfig):
    rule_id: Literal["R016"]
    treat_vpn_as_suspicious: StrictBool = True
    treat_proxy_as_suspicious: StrictBool = True

    @model_validator(mode="after")
    def at_least_one_signal_enabled(self) -> Self:
        if not (self.treat_vpn_as_suspicious or self.treat_proxy_as_suspicious):
            raise ValueError("at least one IP risk signal must be enabled")
        return self


class VelocityConfig(RuleConfig):
    """Too many attempts by one customer inside the enricher's time window."""

    rule_id: Literal["R020"]
    max_attempts: int = Field(default=5, ge=2, strict=True)


class AmountAnomalyConfig(RuleConfig):
    """Amount far above the customer's own average approved payment."""

    rule_id: Literal["R021"]
    thresholds_minor: CurrencyThresholds = Field(min_length=1)
    min_history_count: int = Field(default=3, ge=1, strict=True)
    ratio_threshold: float = Field(default=5.0, gt=1, allow_inf_nan=False)


class GeoMismatchConfig(RuleConfig):
    """Payment IP country differs from the billing country."""

    rule_id: Literal["R022"]


type RuleConfiguration = Annotated[
    HighTransactionAmountConfig
    | NewDeviceHighValueConfig
    | HighRiskCountryConfig
    | SuspiciousIpConfig
    | VelocityConfig
    | AmountAnomalyConfig
    | GeoMismatchConfig,
    Field(discriminator="rule_id"),
]


class RuleSet(BaseModel):
    """Versioned set of enabled or disabled rule configurations."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    rules: tuple[RuleConfiguration, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def rule_ids_must_be_unique(self) -> Self:
        rule_ids = [rule.rule_id for rule in self.rules]
        if len(rule_ids) != len(set(rule_ids)):
            raise ValueError("rule_ids must be unique within a rule set")
        return self
