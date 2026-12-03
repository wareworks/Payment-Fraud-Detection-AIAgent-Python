from datetime import UTC, datetime

from fastapi.testclient import TestClient
from pydantic import SecretStr

from fraud_detection.adapters.outbound import InMemoryFraudCaseRepository
from fraud_detection.api import (
    ApiKeySettings,
    TenantApiKey,
    create_app,
)
from fraud_detection.application import (
    AnalysisContext,
    FraudCaseService,
    TransactionAnalysisPipeline,
)
from fraud_detection.contracts.v1 import (
    DecisionType,
    FraudCaseCreateRequest,
    FraudDecision,
    RecommendedAction,
    RiskAssessment,
    RiskLevel,
    TransactionContext,
)
from fraud_detection.domain import Transaction

_NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
_API_KEY = "case-api-key-that-is-at-least-32-chars"
_TENANT_A_KEY = "tenant-a-case-api-key-at-least-32-chars"
_TENANT_B_KEY = "tenant-b-case-api-key-at-least-32-chars"


def build_case_request() -> FraudCaseCreateRequest:
    return FraudCaseCreateRequest(
        transaction_id="txn-1",
        risk_assessment=RiskAssessment(
            transaction_id="txn-1",
            risk_score=90,
            risk_level=RiskLevel.CRITICAL,
            assessed_at=_NOW,
        ),
        decision=DecisionType.HOLD,
    )


class FixedAssessor:
    def assess(
        self,
        transaction: Transaction,
        context: TransactionContext,
        analysis_context: AnalysisContext | None = None,
    ) -> FraudDecision:
        del analysis_context
        assessment = RiskAssessment(
            transaction_id=transaction.transaction_id,
            risk_score=10,
            risk_level=RiskLevel.LOW,
            assessed_at=_NOW,
        )
        return FraudDecision(
            transaction_id=transaction.transaction_id,
            decision=DecisionType.ALLOW,
            risk_assessment=assessment,
            recommended_action=RecommendedAction.ALLOW,
            decided_at=_NOW,
        )


def build_api_key_settings() -> ApiKeySettings:
    return ApiKeySettings(
        api_key=SecretStr(_API_KEY),
        tenant_api_keys=(
            TenantApiKey(
                api_key=SecretStr(_TENANT_A_KEY),
                tenant_id="tenant-a",
                actor="analyst-a",
            ),
            TenantApiKey(
                api_key=SecretStr(_TENANT_B_KEY),
                tenant_id="tenant-b",
                actor="analyst-b",
            ),
        ),
    )


def build_client(
    *,
    service: FraudCaseService | None = None,
    api_key_settings: ApiKeySettings | None = None,
) -> TestClient:
    case_service = service or FraudCaseService(
        InMemoryFraudCaseRepository(),
        clock=lambda: _NOW,
        case_id_factory=lambda: "case-1",
        audit_id_factory=lambda: "audit-1",
    )
    app = create_app(
        TransactionAnalysisPipeline(FixedAssessor()),
        api_key_settings or build_api_key_settings(),
        fraud_case_service=case_service,
    )
    return TestClient(app)


def test_case_api_creates_idempotently_and_audits_status_updates() -> None:
    client = build_client()
    openapi = client.get("/openapi.json").json()
    headers = {
        "X-API-Key": _TENANT_A_KEY,
        "Idempotency-Key": "create-case-1",
        "X-Request-ID": "request-1",
        "X-Correlation-ID": "correlation-1",
    }
    request = {
        **build_case_request().model_dump(mode="json"),
        "tenant_id": "tenant-b",
    }

    created = client.post("/api/v1/fraud/cases", headers=headers, json=request)
    replay = client.post("/api/v1/fraud/cases", headers=headers, json=request)
    updated = client.patch(
        "/api/v1/fraud/cases/case-1/status",
        headers={
            "X-API-Key": _TENANT_A_KEY,
            "X-Correlation-ID": "correlation-2",
        },
        json={"status": "INVESTIGATING"},
    )

    assert created.status_code == 201
    assert created.json()["tenant_id"] == "tenant-a"
    assert replay.status_code == 200
    assert replay.json()["case_id"] == created.json()["case_id"]
    assert updated.status_code == 200
    assert updated.json()["status"] == "INVESTIGATING"
    assert updated.json()["audit_history"][-1]["actor"] == "analyst-a"
    assert updated.json()["audit_history"][-1]["correlation_id"] == "correlation-2"
    assert openapi["paths"]["/api/v1/fraud/cases"]["post"]["security"] == [
        {"APIKeyHeader": []}
    ]


def test_case_api_does_not_expose_another_tenants_case() -> None:
    service = FraudCaseService(
        InMemoryFraudCaseRepository(),
        clock=lambda: _NOW,
        case_id_factory=lambda: "case-tenant-a",
        audit_id_factory=lambda: "audit-1",
    )
    settings = build_api_key_settings()
    tenant_a = build_client(service=service, api_key_settings=settings)
    created = tenant_a.post(
        "/api/v1/fraud/cases",
        headers={"X-API-Key": _TENANT_A_KEY, "Idempotency-Key": "create-a"},
        json=build_case_request().model_dump(mode="json"),
    )
    assert created.status_code == 201

    tenant_b = build_client(service=service, api_key_settings=settings)
    response = tenant_b.get(
        "/api/v1/fraud/cases/case-tenant-a",
        headers={"X-API-Key": _TENANT_B_KEY},
    )
    transition = tenant_b.patch(
        "/api/v1/fraud/cases/case-tenant-a/status",
        headers={"X-API-Key": _TENANT_B_KEY},
        json={"status": "INVESTIGATING"},
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "fraud case not found"}
    assert transition.status_code == 404
    assert transition.json() == {"detail": "fraud case not found"}


def test_case_api_rejects_shared_key_without_tenant_binding() -> None:
    client = build_client()

    response = client.get(
        "/api/v1/fraud/cases/case-1",
        headers={"X-API-Key": _API_KEY},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Tenant-scoped API key required"}

    missing_key = client.get("/api/v1/fraud/cases/case-1")
    invalid_key = client.get(
        "/api/v1/fraud/cases/case-1",
        headers={"X-API-Key": "not-a-valid-key"},
    )
    assert missing_key.status_code == 401
    assert invalid_key.status_code == 401


def test_case_api_rejects_invalid_status_transition() -> None:
    client = build_client()
    created = client.post(
        "/api/v1/fraud/cases",
        headers={
            "X-API-Key": _TENANT_A_KEY,
            "Idempotency-Key": "create-case",
        },
        json=build_case_request().model_dump(mode="json"),
    )
    assert created.status_code == 201

    response = client.patch(
        "/api/v1/fraud/cases/case-1/status",
        headers={"X-API-Key": _TENANT_A_KEY},
        json={"status": "RESOLVED"},
    )

    assert response.status_code == 409
    assert response.json() == {"detail": "fraud case conflict"}
