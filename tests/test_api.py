from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from fraud_detection.api import (
    ApiKeyPrincipal,
    ApiKeySettings,
    TenantApiKey,
    create_app,
)
from fraud_detection.application import (
    AnalysisContext,
    AssessmentCorrelationError,
    TransactionAnalysisPipeline,
)
from fraud_detection.contracts.v1 import (
    DecisionType,
    FraudDecision,
    RecommendedAction,
    RiskAssessment,
    RiskLevel,
    TransactionContext,
)
from fraud_detection.domain import Transaction

TEST_API_KEY = "test-api-key-that-is-at-least-32-chars"


def build_request() -> dict[str, object]:
    return {
        "transaction_id": "txn-1",
        "customer_id": "customer-1",
        "amount_minor": 12500,
        "currency": "USD",
        "timestamp": "2026-12-03T12:00:00Z",
        "context": {"payment": {"payment_method": "card", "gateway": "mock"}},
    }


def build_decision(transaction_id: str = "txn-1") -> FraudDecision:
    timestamp = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
    return FraudDecision(
        transaction_id=transaction_id,
        decision=DecisionType.REVIEW,
        risk_assessment=RiskAssessment(
            transaction_id=transaction_id,
            risk_score=45,
            risk_level=RiskLevel.ELEVATED,
            reasons=["Assessment port test result"],
            triggered_rule_ids=["R002"],
            assessed_at=timestamp,
        ),
        recommended_action=RecommendedAction.MANUAL_REVIEW,
        decided_at=timestamp,
    )


class FixedAssessor:
    def __init__(self, decision: FraudDecision) -> None:
        self.decision = decision
        self.analysis_contexts: list[AnalysisContext | None] = []

    def assess(
        self,
        transaction: Transaction,
        context: TransactionContext,
        analysis_context: AnalysisContext | None = None,
    ) -> FraudDecision:
        self.analysis_contexts.append(analysis_context)
        if analysis_context is None:
            return self.decision
        risk_assessment = self.decision.risk_assessment.model_copy(
            update={"tenant_id": analysis_context.tenant_id}
        )
        return self.decision.model_copy(
            update={
                "tenant_id": analysis_context.tenant_id,
                "correlation_id": analysis_context.correlation_id,
                "risk_assessment": risk_assessment,
            }
        )


def build_client(decision: FraudDecision | None = None) -> TestClient:
    pipeline = TransactionAnalysisPipeline(FixedAssessor(decision or build_decision()))
    settings = ApiKeySettings(
        api_key=SecretStr(TEST_API_KEY),
        allow_shared_analysis=True,
        shared_analysis_tenant_id="test-tenant",
    )
    return TestClient(create_app(pipeline, settings))


def test_analyze_returns_the_versioned_fraud_decision() -> None:
    decision = build_decision()
    client = build_client(decision)

    response = client.post(
        "/api/v1/fraud/analyze",
        json=build_request(),
        headers={"X-API-Key": TEST_API_KEY},
    )

    assert response.status_code == 200
    expected_risk = decision.risk_assessment.model_copy(
        update={"tenant_id": "test-tenant"}
    )
    expected = decision.model_copy(
        update={"tenant_id": "test-tenant", "risk_assessment": expected_risk}
    )
    assert response.json() == expected.model_dump(mode="json")


def test_analyze_rejects_invalid_v1_contract() -> None:
    client = build_client()
    request = build_request()
    request["amount_minor"] = 0

    response = client.post(
        "/api/v1/fraud/analyze",
        json=request,
        headers={"X-API-Key": TEST_API_KEY},
    )

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "amount_minor"]


def test_analysis_correlation_error_returns_a_safe_server_error() -> None:
    client = build_client(build_decision(transaction_id="txn-other"))

    response = client.post(
        "/api/v1/fraud/analyze",
        json=build_request(),
        headers={"X-API-Key": TEST_API_KEY},
    )

    assert response.status_code == 500
    assert response.json() == {"detail": "transaction analysis failed"}


def test_assessment_correlation_error_returns_a_safe_server_error() -> None:
    class FailingAssessor:
        def assess(
            self,
            transaction: Transaction,
            context: TransactionContext,
            analysis_context: AnalysisContext | None = None,
        ) -> FraudDecision:
            del analysis_context
            raise AssessmentCorrelationError("internal correlation details")

    client = TestClient(
        create_app(
            TransactionAnalysisPipeline(FailingAssessor()),
            ApiKeySettings(
                api_key=SecretStr(TEST_API_KEY),
                allow_shared_analysis=True,
                shared_analysis_tenant_id="test-tenant",
            ),
        )
    )

    response = client.post(
        "/api/v1/fraud/analyze",
        json=build_request(),
        headers={"X-API-Key": TEST_API_KEY},
    )

    assert response.status_code == 500
    assert response.json() == {"detail": "transaction analysis failed"}


def test_liveness_and_readiness_endpoints() -> None:
    client = build_client()

    assert client.get("/health/live").json() == {"status": "alive"}
    assert client.get("/health/ready").json() == {"status": "ready"}


def test_analysis_rejects_missing_or_invalid_api_key() -> None:
    client = build_client()
    invalid_key_value = "not-the-test-key"

    missing_key = client.post("/api/v1/fraud/analyze", json=build_request())
    invalid_key = client.post(
        "/api/v1/fraud/analyze",
        json=build_request(),
        headers={"X-API-Key": invalid_key_value},
    )

    assert missing_key.status_code == 401
    assert invalid_key.status_code == 401
    assert missing_key.json() == {"detail": "Invalid or missing API key"}
    assert invalid_key.headers["www-authenticate"] == "ApiKey"
    assert invalid_key_value not in invalid_key.text


def test_analysis_fails_closed_when_authentication_is_not_configured() -> None:
    pipeline = TransactionAnalysisPipeline(FixedAssessor(build_decision()))
    client = TestClient(create_app(pipeline))

    response = client.post(
        "/api/v1/fraud/analyze",
        json=build_request(),
        headers={"X-API-Key": TEST_API_KEY},
    )

    assert response.status_code == 503
    assert response.json() == {"detail": "API authentication is not configured"}
    assert client.get("/health/live").status_code == 200
    assert client.get("/health/ready").status_code == 503


def test_shared_analysis_key_requires_explicit_single_tenant_mode() -> None:
    client = TestClient(
        create_app(
            TransactionAnalysisPipeline(FixedAssessor(build_decision())),
            ApiKeySettings(api_key=SecretStr(TEST_API_KEY)),
        )
    )

    response = client.post(
        "/api/v1/fraud/analyze",
        json=build_request(),
        headers={"X-API-Key": TEST_API_KEY},
    )

    assert response.status_code == 403
    assert response.json() == {
        "detail": "Tenant-scoped API key required for transaction analysis"
    }
    assert client.get("/health/ready").status_code == 503


def test_tenant_key_context_reaches_analysis_and_validates_body_tenant() -> None:
    tenant_key = "tenant-a-analysis-key-at-least-32-characters"
    assessor = FixedAssessor(build_decision())
    settings = ApiKeySettings(
        tenant_api_keys=(
            TenantApiKey(
                api_key=SecretStr(tenant_key),
                tenant_id="tenant-a",
                actor="tenant-a-service",
            ),
        )
    )
    client = TestClient(create_app(TransactionAnalysisPipeline(assessor), settings))

    request = build_request()
    request["tenant_id"] = "tenant-a"
    response = client.post(
        "/api/v1/fraud/analyze",
        json=request,
        headers={
            "X-API-Key": tenant_key,
            "X-Correlation-ID": "corr-tenant-a",
            "X-Request-ID": "request-tenant-a",
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["tenant_id"] == "tenant-a"
    assert result["risk_assessment"]["tenant_id"] == "tenant-a"
    assert result["correlation_id"] == "corr-tenant-a"
    assert assessor.analysis_contexts == [
        AnalysisContext(
            tenant_id="tenant-a",
            actor="tenant-a-service",
            correlation_id="corr-tenant-a",
            request_id="request-tenant-a",
        )
    ]

    request["tenant_id"] = "tenant-b"
    mismatch = client.post(
        "/api/v1/fraud/analyze",
        json=request,
        headers={"X-API-Key": tenant_key},
    )
    assert mismatch.status_code == 403
    assert mismatch.json() == {
        "detail": "request tenant does not match authenticated tenant"
    }
    assert len(assessor.analysis_contexts) == 1


def test_api_key_settings_validate_and_mask_secret() -> None:
    settings = ApiKeySettings(api_key=SecretStr(TEST_API_KEY))

    assert TEST_API_KEY not in repr(settings)
    assert TEST_API_KEY not in str(settings.model_dump())
    with pytest.raises(ValidationError):
        ApiKeySettings(api_key=SecretStr("short"))
    with pytest.raises(ValidationError):
        ApiKeySettings(
            api_key=SecretStr(TEST_API_KEY),
            allow_shared_analysis=True,
        )


def test_tenant_api_keys_bind_principal_and_reject_duplicate_secrets() -> None:
    tenant_key = "tenant-api-key-that-is-at-least-32-chars"
    settings = ApiKeySettings(
        api_key=SecretStr(TEST_API_KEY),
        tenant_api_keys=(
            TenantApiKey(
                api_key=SecretStr(tenant_key),
                tenant_id="tenant-a",
                actor="service-a",
            ),
        ),
    )

    valid, principal = settings.authenticate(tenant_key)
    shared_key_valid, shared_key_principal = settings.authenticate(TEST_API_KEY)

    assert valid is True
    assert principal == ApiKeyPrincipal(tenant_id="tenant-a", actor="service-a")
    assert shared_key_valid is True
    assert shared_key_principal is None
    assert tenant_key not in repr(settings)
    with pytest.raises(ValidationError):
        ApiKeySettings(
            api_key=SecretStr(TEST_API_KEY),
            tenant_api_keys=(
                TenantApiKey(
                    api_key=SecretStr(TEST_API_KEY),
                    tenant_id="tenant-a",
                    actor="service-a",
                ),
            ),
        )


def test_openapi_declares_api_key_authentication() -> None:
    openapi = build_client().get("/openapi.json").json()

    assert openapi["components"]["securitySchemes"]["APIKeyHeader"]["name"] == (
        "X-API-Key"
    )
    assert openapi["paths"]["/api/v1/fraud/analyze"]["post"]["security"] == [
        {"APIKeyHeader": []}
    ]
