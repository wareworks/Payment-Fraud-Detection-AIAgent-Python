"""Validated score thresholds for payment decision policy."""

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

type PolicyThreshold = Annotated[int, Field(ge=0, le=99, strict=True)]


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    allow_max: PolicyThreshold = 39
    review_max: PolicyThreshold = 60
    hold_max: PolicyThreshold = 80

    @model_validator(mode="after")
    def thresholds_must_be_increasing(self) -> Self:
        if not self.allow_max < self.review_max < self.hold_max:
            raise ValueError("policy thresholds must be strictly increasing")
        return self
