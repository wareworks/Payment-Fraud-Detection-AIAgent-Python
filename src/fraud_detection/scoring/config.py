"""Validated configuration for weighted 0-100 risk scoring."""

from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

type RuleId = Annotated[str, StringConstraints(pattern=r"^R[0-9]{3}$")]
type RuleWeight = Annotated[int, Field(ge=0, le=100, strict=True)]
type ScoreThreshold = Annotated[int, Field(ge=0, le=99, strict=True)]


class RiskScoringConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    rule_weights: dict[RuleId, RuleWeight] = Field(default_factory=dict)
    low_max: ScoreThreshold = 20
    medium_max: ScoreThreshold = 40
    elevated_max: ScoreThreshold = 60
    high_max: ScoreThreshold = 80

    @model_validator(mode="after")
    def thresholds_must_be_increasing(self) -> Self:
        thresholds = (self.low_max, self.medium_max, self.elevated_max, self.high_max)
        if any(left >= right for left, right in zip(thresholds, thresholds[1:])):
            raise ValueError("risk thresholds must be strictly increasing")
        return self
