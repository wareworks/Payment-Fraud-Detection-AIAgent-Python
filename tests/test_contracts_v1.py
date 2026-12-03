import json

import pytest
from pydantic import ValidationError

from fraud_detection.contracts.v1 import (
    AlertEvent,
    AlertSeverity,
    AuditEvent,
    AuditResult,
    DecisionType,
    FraudCase,
    FraudCaseStatus,
    FraudDecision,
    PaymentAction,
    PaymentActionStatus,
    PaymentActionType,
    RecommendedAction,
    RiskAssessment,
    RiskLevel,
    TransactionRequest,
)


def valid_request_payload() -> dict[str, object]:
    return {
        "transaction_id": "txn-1",
        "customer_id": "customer-1",
        "amount_minor": 7500000,
        "currency": "INR",
        "timestamp": "2026-12-03T12:00:00Z",
        "context": {
            "payment": {"payment_method": "card", "gateway": "mock"},
            "customer": {"previous_transaction_count": 3},
            "device": {"device_id": "device-token", "is_new": True},
            "ip": {"ip_address": "192.0.2.1", "country_code": "IN"},
            "location": {"country_code": "IN"},
            "metadata": {"source": "demo", "signals": ["new-device", "high-value"]},
        },
    }


def test_transaction_request_round_trips_as_json() -> None:
    request = TransactionRequest.model_validate(valid_request_payload())
    encoded = request.model_dump_json()
    decoded = json.loads(encoded)

    assert decoded["amount_minor"] == 7500000
    assert decoded["context"]["ip"]["ip_address"] == "192.0.2.1"
    assert TransactionRequest.model_validate_json(encoded) == request


def test_transaction_request_ignores_additive_unknown_fields() -> None:
    payload = valid_request_payload()
    payload["future_optional_field"] = "compatible"

    request = TransactionRequest.model_validate(payload)

    assert "future_optional_field" not in request.model_dump(mode="json")


def test_transaction_request_rejects_non_json_numeric_metadata() -> None:
    payload = valid_request_payload()
    payload["context"]["metadata"] = {"not_finite": float("nan")}  # type: ignore[index]

    with pytest.raises(ValidationError):
        TransactionRequest.model_validate(payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("amount_minor", 0),
        ("currency", "usd"),
        ("timestamp", "2026-12-03T12:00:00"),
        ("timestamp", 1_798_291_200),
    ],
)
def test_transaction_request_rejects_invalid_known_fields(
    field: str, value: object
) -> None:
    payload = valid_request_payload()
    payload[field] = value

    with pytest.raises(ValidationError):
        TransactionRequest.model_validate(payload)


def test_decision_action_and_audit_contracts_serialize() -> None:
    assessment = RiskAssessment(
        transaction_id="txn-1",
        risk_score=91,
        risk_level=RiskLevel.CRITICAL,
        reasons=["New device"],
        triggered_rule_ids=["R006"],
        assessed_at="2026-12-03T12:00:00Z",
    )
    decision = FraudDecision(
        transaction_id="txn-1",
        decision=DecisionType.HOLD,
        risk_assessment=assessment,
        recommended_action=RecommendedAction.MANUAL_REVIEW,
        decided_at="2026-12-03T12:00:01Z",
    )
    action = PaymentAction(
        action_id="action-1",
        transaction_id="txn-1",
        action_type=PaymentActionType.HOLD,
        status=PaymentActionStatus.REQUESTED,
        idempotency_key="txn-1:hold",
        requested_at="2026-12-03T12:00:02Z",
    )
    audit = AuditEvent(
        audit_id="audit-1",
        timestamp="2026-12-03T12:00:02Z",
        action="PAYMENT_HOLD_REQUESTED",
        resource_type="transaction",
        resource_id="txn-1",
        result=AuditResult.SUCCESS,
    )
    alert = AlertEvent(
        alert_id="alert-1",
        event_type="CRITICAL_FRAUD",
        severity=AlertSeverity.CRITICAL,
        transaction_id="txn-1",
        title="Transaction requires review",
        created_at="2026-12-03T12:00:03Z",
    )
    case = FraudCase(
        case_id="case-1",
        transaction_id="txn-1",
        risk_assessment=assessment,
        decision=DecisionType.HOLD,
        action=action,
        status=FraudCaseStatus.OPEN,
        created_at="2026-12-03T12:00:00Z",
        updated_at="2026-12-03T12:00:03Z",
        audit_history=[audit],
    )

    assert json.loads(decision.model_dump_json())["decision"] == "HOLD"
    assert json.loads(action.model_dump_json())["status"] == "REQUESTED"
    assert json.loads(audit.model_dump_json())["result"] == "SUCCESS"
    assert json.loads(alert.model_dump_json())["severity"] == "CRITICAL"
    case_payload = json.loads(case.model_dump_json())
    assert case_payload["audit_history"][0]["audit_id"] == "audit-1"


def test_fraud_decision_rejects_assessment_for_another_transaction() -> None:
    assessment = RiskAssessment(
        transaction_id="txn-other",
        risk_score=10,
        risk_level=RiskLevel.LOW,
        assessed_at="2026-12-03T12:00:00Z",
    )

    with pytest.raises(ValidationError, match="risk assessment"):
        FraudDecision(
            transaction_id="txn-1",
            decision=DecisionType.ALLOW,
            risk_assessment=assessment,
            recommended_action=RecommendedAction.ALLOW,
            decided_at="2026-12-03T12:00:01Z",
        )
