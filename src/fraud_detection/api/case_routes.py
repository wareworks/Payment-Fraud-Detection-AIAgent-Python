"""Minimal authenticated, tenant-scoped fraud case routes."""

from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict

from fraud_detection.api.security import (
    ApiKeyPrincipal,
    require_tenant_api_key,
)
from fraud_detection.application import FraudCaseService
from fraud_detection.contracts.v1 import (
    FraudCase,
    FraudCaseCreateRequest,
    FraudCaseStatusUpdateRequest,
)
from fraud_detection.contracts.v1.models import NonEmptyString
from fraud_detection.ports.outbound import FraudCaseCreateOutcome


class FraudCasePrincipal(BaseModel):
    """Tenant and actor resolved from a trusted authenticated identity."""

    model_config = ConfigDict(frozen=True)

    tenant_id: NonEmptyString
    actor: NonEmptyString


def get_fraud_case_service(request: Request) -> FraudCaseService:
    service = getattr(request.app.state, "fraud_case_service", None)
    if not isinstance(service, FraudCaseService):
        raise HTTPException(
            status_code=503,
            detail="fraud case management is not configured",
        )
    return service


def get_fraud_case_principal(
    principal: Annotated[ApiKeyPrincipal, Depends(require_tenant_api_key)],
) -> FraudCasePrincipal:
    return FraudCasePrincipal(tenant_id=principal.tenant_id, actor=principal.actor)


def _header_value(request: Request, name: str) -> str | None:
    value = request.headers.get(name)
    return value.strip() if value is not None and value.strip() else None


router = APIRouter(
    prefix="/api/v1/fraud/cases",
    tags=["fraud-cases"],
)


@router.post(
    "",
    response_model=FraudCase,
    status_code=201,
    responses={
        401: {"description": "Missing or invalid API key"},
        403: {"description": "Tenant-scoped API key required"},
        409: {"description": "Idempotency key conflicts with an earlier request"},
        503: {"description": "Case management or tenant resolution is not configured"},
    },
)
def create_case(
    case_request: FraudCaseCreateRequest,
    response: Response,
    request: Request,
    idempotency_key: Annotated[
        str, Header(alias="Idempotency-Key", min_length=1, max_length=128)
    ],
    service: Annotated[FraudCaseService, Depends(get_fraud_case_service)],
    principal: Annotated[FraudCasePrincipal, Depends(get_fraud_case_principal)],
) -> FraudCase:
    result = service.create_case(
        case_request,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        idempotency_key=idempotency_key,
        request_id=_header_value(request, "X-Request-ID"),
        correlation_id=_header_value(request, "X-Correlation-ID"),
    )
    if result.case is None:
        raise HTTPException(status_code=500, detail="fraud case creation failed")
    if result.outcome is FraudCaseCreateOutcome.REPLAYED:
        response.status_code = 200
    return result.case


@router.get(
    "/{case_id}",
    response_model=FraudCase,
    responses={
        401: {"description": "Missing or invalid API key"},
        403: {"description": "Tenant-scoped API key required"},
        404: {"description": "Fraud case not found"},
        503: {"description": "Case management or tenant resolution is not configured"},
    },
)
def get_case(
    case_id: str,
    service: Annotated[FraudCaseService, Depends(get_fraud_case_service)],
    principal: Annotated[FraudCasePrincipal, Depends(get_fraud_case_principal)],
) -> FraudCase:
    return service.get_case(case_id, tenant_id=principal.tenant_id)


@router.patch(
    "/{case_id}/status",
    response_model=FraudCase,
    responses={
        401: {"description": "Missing or invalid API key"},
        403: {"description": "Tenant-scoped API key required"},
        404: {"description": "Fraud case not found"},
        409: {"description": "Case status transition conflicts with current state"},
        503: {"description": "Case management or tenant resolution is not configured"},
    },
)
def update_case_status(
    case_id: str,
    update: FraudCaseStatusUpdateRequest,
    request: Request,
    service: Annotated[FraudCaseService, Depends(get_fraud_case_service)],
    principal: Annotated[FraudCasePrincipal, Depends(get_fraud_case_principal)],
) -> FraudCase:
    return service.transition_case(
        case_id,
        update.status,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        request_id=_header_value(request, "X-Request-ID"),
        correlation_id=_header_value(request, "X-Correlation-ID"),
    )
