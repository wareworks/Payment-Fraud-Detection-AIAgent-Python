"""Opt-in local smoke and latency check for the configured Ollama model."""

import json

from fraud_detection.adapters.outbound.llm import (
    OllamaSettings,
    OllamaTransactionAdvisor,
)
from fraud_detection.application import (
    AdvisoryFeatures,
    AdvisoryModelUnavailable,
    AdvisoryRecommendation,
)
from fraud_detection.contracts.v1 import DecisionType, RiskLevel


def main() -> None:
    """Run one synthetic inference and print non-sensitive runtime metadata."""
    settings = OllamaSettings.from_environment()
    features = AdvisoryFeatures(
        deterministic_decision=DecisionType.REVIEW,
        deterministic_recommendation=AdvisoryRecommendation.MANUAL_REVIEW,
        risk_score=45,
        risk_level=RiskLevel.ELEVATED,
        triggered_rule_count=1,
        high_amount_signal=False,
        new_device_signal=True,
        network_risk_signal=False,
        location_signal=False,
    )
    try:
        inference = OllamaTransactionAdvisor(settings).recommend(features)
    except AdvisoryModelUnavailable as error:
        print(
            json.dumps(
                {"status": "unavailable", "error_code": error.code},
                sort_keys=True,
            )
        )
        raise SystemExit(2) from error

    print(
        json.dumps(
            {
                "status": "ok",
                "model": inference.model,
                "context_window": settings.num_ctx,
                "latency_ms": inference.latency_ms,
                "agent_decision": inference.output.decision.value,
                "reason_codes": [
                    reason_code.value
                    for reason_code in inference.output.reason_codes
                ],
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
