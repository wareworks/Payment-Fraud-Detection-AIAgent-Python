"""Policy outcomes and non-executing action recommendations."""

from dataclasses import dataclass
from enum import StrEnum

from fraud_detection.domain import RiskAssessment


class Decision(StrEnum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    HOLD = "HOLD"
    BLOCK = "BLOCK"


class RecommendedAction(StrEnum):
    ALLOW = "ALLOW"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    HOLD_PAYMENT = "HOLD_PAYMENT"
    BLOCK_PAYMENT = "BLOCK_PAYMENT"


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    decision: Decision
    recommended_action: RecommendedAction
    risk_assessment: RiskAssessment

    @property
    def transaction_id(self) -> str:
        return self.risk_assessment.transaction_id
