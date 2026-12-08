"""FastAPI transport adapter for the transaction-analysis use case."""

from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from fraud_detection.api.case_routes import (
    router as fraud_case_router,
)
from fraud_detection.api.security import (
    ApiKeyPrincipal,
    ApiKeySettings,
    require_analysis_principal,
)
from fraud_detection.application import (
    AnalysisContext,
    AssessmentCorrelationError,
    FraudCaseConcurrencyConflict,
    FraudCaseIdempotencyConflict,
    FraudCaseNotFound,
    FraudCaseService,
    FraudCaseTransitionRejected,
    TenantAssessmentConfigurationError,
    TenantIdentityMismatch,
    TransactionAnalysisError,
    TransactionAnalysisPipeline,
)
from fraud_detection.contracts.v1 import FraudDecision, TransactionRequest


def get_transaction_pipeline(request: Request) -> TransactionAnalysisPipeline:
    """Resolve the application use case from the app's composition root."""
    pipeline = getattr(request.app.state, "transaction_analysis_pipeline", None)
    if not isinstance(pipeline, TransactionAnalysisPipeline):
        raise HTTPException(
            status_code=503,
            detail="transaction analysis is not configured",
        )
    return pipeline


def _analysis_error_response() -> JSONResponse:
    return JSONResponse(
        status_code=500,
        content={"detail": "transaction analysis failed"},
    )


def _optional_context_header(request: Request, name: str) -> str | None:
    value = request.headers.get(name)
    if value is None or not value.strip():
        return None
    value = value.strip()
    if len(value) > 128:
        raise HTTPException(status_code=422, detail=f"{name} must be at most 128 chars")
    return value


def create_app(
    pipeline: TransactionAnalysisPipeline,
    api_key_settings: ApiKeySettings | None = None,
    *,
    fraud_case_service: FraudCaseService | None = None,
) -> FastAPI:
    """Build an API app with fail-closed authentication and case routing."""
    app = FastAPI(
        title="Payment Fraud Detection API",
        version="0.1.0",
        description=(
            "Versioned HTTP interface for transaction analysis and "
            "tenant-scoped case management."
        ),
    )
    app.state.transaction_analysis_pipeline = pipeline
    app.state.api_key_settings = api_key_settings
    app.state.fraud_case_service = fraud_case_service
    app.include_router(fraud_case_router)

    @app.exception_handler(TransactionAnalysisError)
    async def handle_pipeline_error(
        request: Request, exc: TransactionAnalysisError
    ) -> JSONResponse:
        return _analysis_error_response()

    @app.exception_handler(TenantIdentityMismatch)
    async def handle_tenant_identity_mismatch(
        request: Request, exc: TenantIdentityMismatch
    ) -> JSONResponse:
        return JSONResponse(
            status_code=403,
            content={"detail": "request tenant does not match authenticated tenant"},
        )

    @app.exception_handler(TenantAssessmentConfigurationError)
    async def handle_tenant_assessment_configuration_error(
        request: Request, exc: TenantAssessmentConfigurationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={"detail": "tenant analysis is not configured"},
        )

    @app.exception_handler(AssessmentCorrelationError)
    async def handle_assessment_error(
        request: Request, exc: AssessmentCorrelationError
    ) -> JSONResponse:
        return _analysis_error_response()

    @app.exception_handler(FraudCaseNotFound)
    async def handle_case_not_found(
        request: Request, exc: FraudCaseNotFound
    ) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": "fraud case not found"})

    @app.exception_handler(FraudCaseIdempotencyConflict)
    @app.exception_handler(FraudCaseTransitionRejected)
    @app.exception_handler(FraudCaseConcurrencyConflict)
    async def handle_case_conflict(
        request: Request, exc: Exception
    ) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": "fraud case conflict"})

    @app.post(
        "/api/v1/fraud/analyze",
        response_model=FraudDecision,
        tags=["fraud"],
        responses={
            401: {"description": "Missing or invalid API key"},
            403: {"description": "Tenant binding or request assertion is invalid"},
            422: {"description": "Invalid request or correlation header"},
            500: {"description": "Transaction analysis failed"},
            503: {
                "description": (
                    "Analysis, API authentication, or tenant configuration is "
                    "not configured"
                )
            },
        },
    )
    def analyze_transaction(
        transaction_request: TransactionRequest,
        request: Request,
        transaction_pipeline: Annotated[
            TransactionAnalysisPipeline, Depends(get_transaction_pipeline)
        ],
        principal: Annotated[ApiKeyPrincipal, Depends(require_analysis_principal)],
    ) -> FraudDecision:
        analysis_context = AnalysisContext(
            tenant_id=principal.tenant_id,
            actor=principal.actor,
            correlation_id=_optional_context_header(request, "X-Correlation-ID"),
            request_id=_optional_context_header(request, "X-Request-ID"),
        )
        return transaction_pipeline.analyze(
            transaction_request,
            analysis_context=analysis_context,
        )

    @app.get("/health/live", tags=["health"])
    def liveness() -> dict[str, str]:
        return {"status": "alive"}

    @app.get(
        "/health/ready",
        tags=["health"],
        responses={503: {"description": "Transaction analysis is not configured"}},
    )
    def readiness(
        request: Request,
        transaction_pipeline: Annotated[
            TransactionAnalysisPipeline, Depends(get_transaction_pipeline)
        ],
    ) -> dict[str, str]:
        if not isinstance(
            getattr(request.app.state, "api_key_settings", None),
            ApiKeySettings,
        ) or not request.app.state.api_key_settings.analysis_auth_configured:
            raise HTTPException(
                status_code=503,
                detail="analysis authentication is not configured",
            )
        return {"status": "ready"}

    return app
