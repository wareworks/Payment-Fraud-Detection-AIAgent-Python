"""Untrusted LLM advice kept separate from deterministic fraud decisions."""

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from fraud_detection.contracts.v1 import (
    DecisionType,
    FraudDecision,
    RecommendedAction,
    RiskLevel,
    TransactionContext,
)

_PAYMENT_DATA_PATTERN = re.compile(
    r"\b(?:card\s*number|pan|cvv|cvc|security\s*code|bank\s*account"
    r"(?:\s*(?:number|no\.?))?)\b|(?:\d[ -]?){13,19}\b",
    re.IGNORECASE,
)


class AdvisoryRecommendation(StrEnum):
    ALLOW = "ALLOW"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    HOLD_PAYMENT = "HOLD_PAYMENT"
    BLOCK_PAYMENT = "BLOCK_PAYMENT"


class AgentDecision(StrEnum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    HOLD = "HOLD"
    BLOCK = "BLOCK"


class AgentReasonCode(StrEnum):
    HIGH_AMOUNT = "HIGH_AMOUNT"
    NEW_DEVICE = "NEW_DEVICE"
    NETWORK_RISK = "NETWORK_RISK"
    LOCATION_RISK = "LOCATION_RISK"
    POLICY_REVIEW = "POLICY_REVIEW"
    INSUFFICIENT_SIGNAL = "INSUFFICIENT_SIGNAL"


class AdvisoryReasonCode(StrEnum):
    HIGH_AMOUNT = "HIGH_AMOUNT"
    NEW_DEVICE = "NEW_DEVICE"
    NETWORK_RISK = "NETWORK_RISK"
    LOCATION_RISK = "LOCATION_RISK"
    POLICY_REVIEW = "POLICY_REVIEW"
    INSUFFICIENT_SIGNAL = "INSUFFICIENT_SIGNAL"
    ADVISORY_UNAVAILABLE = "ADVISORY_UNAVAILABLE"


class AdvisoryFeatures(BaseModel):
    """Minimized, identity-free facts supplied to the local model."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    deterministic_decision: DecisionType
    deterministic_recommendation: AdvisoryRecommendation
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    triggered_rule_count: int = Field(ge=0)
    high_amount_signal: bool
    new_device_signal: bool
    network_risk_signal: bool
    location_signal: bool


class LLMRecommendation(BaseModel):
    """Bounded, non-authoritative agent flag and explanation."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    decision: AgentDecision
    reason_codes: tuple[AgentReasonCode, ...] = Field(max_length=4)
    explanation: str = Field(min_length=1, max_length=400)

    @field_validator("reason_codes")
    @classmethod
    def reject_duplicate_reason_codes(
        cls,
        value: tuple[AgentReasonCode, ...],
    ) -> tuple[AgentReasonCode, ...]:
        if len(value) != len(set(value)):
            raise ValueError("reason_codes must be unique")
        return value

    @field_validator("explanation")
    @classmethod
    def reject_payment_data(cls, value: str) -> str:
        if _PAYMENT_DATA_PATTERN.search(value):
            raise ValueError("explanation must not contain payment credentials")
        return value


@dataclass(frozen=True, slots=True)
class AdvisoryInference:
    output: LLMRecommendation
    model: str
    latency_ms: int


class AdvisoryModelUnavailable(RuntimeError):
    """The advisory model could not provide a valid, bounded response."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class AdvisoryModelPort(Protocol):
    """Request a strict recommendation using minimized assessment features."""

    def recommend(self, features: AdvisoryFeatures) -> AdvisoryInference: ...


class AdvisoryStatus(StrEnum):
    AVAILABLE = "AVAILABLE"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    DISABLED = "DISABLED"


class AdvisoryResult(BaseModel):
    """User-facing advisory, always distinct from the authoritative decision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: AdvisoryStatus
    recommendation: AdvisoryRecommendation
    model_recommendation: AgentDecision | None
    reason_codes: tuple[AdvisoryReasonCode, ...]
    explanation: str
    model: str | None
    latency_ms: int | None
    requires_human_confirmation: bool = True


class TransactionAdvisoryService:
    """Invoke an optional model advisor without weakening deterministic policy."""

    def __init__(self, model: AdvisoryModelPort) -> None:
        self._model = model

    def advise(
        self,
        decision: FraudDecision,
        context: TransactionContext,
    ) -> AdvisoryResult:
        return self.advise_with_features(
            decision,
            self.features_for(decision, context),
        )

    def advise_with_features(
        self,
        decision: FraudDecision,
        features: AdvisoryFeatures,
    ) -> AdvisoryResult:
        """Use a prepared feature snapshot, preserving it for inspectable flows."""
        floor = features.deterministic_recommendation
        if (
            features.deterministic_decision is not decision.decision
            or floor is not _deterministic_floor(decision.recommended_action)
        ):
            raise ValueError(
                "advisory features do not match the deterministic decision"
            )
        try:
            inference = self._model.recommend(features)
        except AdvisoryModelUnavailable:
            return AdvisoryResult(
                status=AdvisoryStatus.MANUAL_REVIEW,
                recommendation=_stricter(floor, AdvisoryRecommendation.MANUAL_REVIEW),
                model_recommendation=None,
                reason_codes=(AdvisoryReasonCode.ADVISORY_UNAVAILABLE,),
                explanation=(
                    "The local advisory model was unavailable or returned an "
                    "invalid response. Human review is required; deterministic "
                    "policy restrictions remain in force."
                ),
                model=None,
                latency_ms=None,
            )

        recommendation = _stricter(
            floor,
            _recommendation_for_agent_decision(inference.output.decision),
        )
        return AdvisoryResult(
            status=AdvisoryStatus.AVAILABLE,
            recommendation=recommendation,
            model_recommendation=inference.output.decision,
            reason_codes=tuple(
                AdvisoryReasonCode(reason_code.value)
                for reason_code in inference.output.reason_codes
            ),
            explanation=inference.output.explanation,
            model=inference.model,
            latency_ms=inference.latency_ms,
        )

    @staticmethod
    def features_for(
        decision: FraudDecision,
        context: TransactionContext,
    ) -> AdvisoryFeatures:
        """Build the exact minimized feature object supplied to the model."""
        floor = _deterministic_floor(decision.recommended_action)
        return _features(decision, context, floor)


def _deterministic_floor(action: RecommendedAction) -> AdvisoryRecommendation:
    return {
        RecommendedAction.ALLOW: AdvisoryRecommendation.ALLOW,
        RecommendedAction.MANUAL_REVIEW: AdvisoryRecommendation.MANUAL_REVIEW,
        RecommendedAction.HOLD_PAYMENT: AdvisoryRecommendation.HOLD_PAYMENT,
        RecommendedAction.BLOCK_PAYMENT: AdvisoryRecommendation.BLOCK_PAYMENT,
        RecommendedAction.RELEASE_PAYMENT: AdvisoryRecommendation.MANUAL_REVIEW,
    }[action]


def _stricter(
    first: AdvisoryRecommendation,
    second: AdvisoryRecommendation,
) -> AdvisoryRecommendation:
    order = {
        AdvisoryRecommendation.ALLOW: 0,
        AdvisoryRecommendation.MANUAL_REVIEW: 1,
        AdvisoryRecommendation.HOLD_PAYMENT: 2,
        AdvisoryRecommendation.BLOCK_PAYMENT: 3,
    }
    return first if order[first] >= order[second] else second


def _recommendation_for_agent_decision(
    decision: AgentDecision,
) -> AdvisoryRecommendation:
    return {
        AgentDecision.ALLOW: AdvisoryRecommendation.ALLOW,
        AgentDecision.REVIEW: AdvisoryRecommendation.MANUAL_REVIEW,
        AgentDecision.HOLD: AdvisoryRecommendation.HOLD_PAYMENT,
        AgentDecision.BLOCK: AdvisoryRecommendation.BLOCK_PAYMENT,
    }[decision]


def _features(
    decision: FraudDecision,
    context: TransactionContext,
    floor: AdvisoryRecommendation,
) -> AdvisoryFeatures:
    rule_ids = set(decision.risk_assessment.triggered_rule_ids)
    return AdvisoryFeatures(
        deterministic_decision=decision.decision,
        deterministic_recommendation=floor,
        risk_score=decision.risk_assessment.risk_score,
        risk_level=decision.risk_assessment.risk_level,
        triggered_rule_count=len(rule_ids),
        high_amount_signal=bool({"R002", "R006", "R021"} & rule_ids),
        new_device_signal=bool(context.device and context.device.is_new),
        network_risk_signal=bool(
            (context.ip and (context.ip.is_vpn or context.ip.is_proxy))
            or "R020" in rule_ids
        ),
        location_signal=bool({"R014", "R022"} & rule_ids),
    )


def disabled_advisory(decision: FraudDecision) -> AdvisoryResult:
    """Return a clear non-model result when an outer app disables the adapter."""
    return AdvisoryResult(
        status=AdvisoryStatus.DISABLED,
        recommendation=_deterministic_floor(decision.recommended_action),
        model_recommendation=None,
        reason_codes=(),
        explanation="Local LLM advisory is disabled; deterministic policy applies.",
        model=None,
        latency_ms=None,
    )
