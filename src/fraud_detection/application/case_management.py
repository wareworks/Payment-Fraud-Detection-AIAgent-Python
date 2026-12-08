"""Tenant-scoped fraud case lifecycle use cases."""

import json
from collections.abc import Callable
from datetime import datetime
from hashlib import sha256
from uuid import uuid4

from fraud_detection.contracts.v1 import (
    AuditEvent,
    AuditResult,
    FraudCase,
    FraudCaseCreateRequest,
    FraudCaseStatus,
)
from fraud_detection.ports.outbound.fraud_cases import (
    FraudCaseCreateOutcome,
    FraudCaseCreateResult,
    FraudCaseRepository,
)

_ALLOWED_TRANSITIONS: dict[FraudCaseStatus, frozenset[FraudCaseStatus]] = {
    FraudCaseStatus.OPEN: frozenset(
        {FraudCaseStatus.INVESTIGATING, FraudCaseStatus.ESCALATED}
    ),
    FraudCaseStatus.INVESTIGATING: frozenset(
        {
            FraudCaseStatus.CONFIRMED_FRAUD,
            FraudCaseStatus.FALSE_POSITIVE,
            FraudCaseStatus.RESOLVED,
            FraudCaseStatus.ESCALATED,
        }
    ),
    FraudCaseStatus.CONFIRMED_FRAUD: frozenset(
        {FraudCaseStatus.RESOLVED, FraudCaseStatus.ESCALATED}
    ),
    FraudCaseStatus.FALSE_POSITIVE: frozenset(
        {FraudCaseStatus.INVESTIGATING, FraudCaseStatus.RESOLVED}
    ),
    FraudCaseStatus.ESCALATED: frozenset(
        {
            FraudCaseStatus.INVESTIGATING,
            FraudCaseStatus.CONFIRMED_FRAUD,
            FraudCaseStatus.FALSE_POSITIVE,
            FraudCaseStatus.RESOLVED,
        }
    ),
    FraudCaseStatus.RESOLVED: frozenset(),
}


class FraudCaseNotFound(Exception):
    """No case is visible in the requested tenant scope."""


class FraudCaseTransitionRejected(Exception):
    """The requested case status transition is not allowed."""


class FraudCaseIdempotencyConflict(Exception):
    """An idempotency key was reused with different creation input."""


class FraudCaseConcurrencyConflict(Exception):
    """A case changed after it was read for a lifecycle update."""


class FraudCaseService:
    """Manage case state and audit records through a tenant-scoped repository."""

    def __init__(
        self,
        repository: FraudCaseRepository,
        *,
        clock: Callable[[], datetime],
        case_id_factory: Callable[[], str] | None = None,
        audit_id_factory: Callable[[], str] | None = None,
    ) -> None:
        self._repository = repository
        self._clock = clock
        self._case_id_factory = case_id_factory or (lambda: uuid4().hex)
        self._audit_id_factory = audit_id_factory or (lambda: uuid4().hex)

    def create_case(
        self,
        request: FraudCaseCreateRequest,
        *,
        tenant_id: str,
        actor: str,
        idempotency_key: str,
        request_id: str | None = None,
        correlation_id: str | None = None,
    ) -> FraudCaseCreateResult:
        self._require_identity(tenant_id, actor)
        if not idempotency_key.strip() or len(idempotency_key) > 128:
            raise ValueError("idempotency_key must contain 1 to 128 characters")

        canonical_request = json.dumps(
            request.model_dump(mode="json"),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        request_fingerprint = sha256(canonical_request.encode("utf-8")).hexdigest()
        now = self._clock()
        case_id = self._case_id_factory()
        audit = self._audit(
            tenant_id=tenant_id,
            actor=actor,
            action="fraud_case.created",
            case_id=case_id,
            timestamp=now,
            request_id=request_id,
            correlation_id=correlation_id,
            metadata={"status": FraudCaseStatus.OPEN.value},
        )
        case = FraudCase(
            case_id=case_id,
            tenant_id=tenant_id,
            transaction_id=request.transaction_id,
            risk_assessment=request.risk_assessment,
            decision=request.decision,
            action=request.action,
            status=FraudCaseStatus.OPEN,
            evidence=request.evidence,
            created_at=now,
            updated_at=now,
            audit_history=[audit],
        )
        result = self._repository.create(
            case,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            request_fingerprint=request_fingerprint,
        )
        if result.outcome is FraudCaseCreateOutcome.CONFLICT:
            raise FraudCaseIdempotencyConflict
        if result.case is None:
            raise RuntimeError("case repository returned no case")
        return result

    def get_case(self, case_id: str, *, tenant_id: str) -> FraudCase:
        self._require_tenant(tenant_id)
        case = self._repository.get_by_id(tenant_id, case_id)
        if case is None:
            raise FraudCaseNotFound
        return case

    def transition_case(
        self,
        case_id: str,
        target_status: FraudCaseStatus,
        *,
        tenant_id: str,
        actor: str,
        request_id: str | None = None,
        correlation_id: str | None = None,
    ) -> FraudCase:
        self._require_identity(tenant_id, actor)
        case = self.get_case(case_id, tenant_id=tenant_id)
        if target_status is case.status:
            return case
        if target_status not in _ALLOWED_TRANSITIONS[case.status]:
            raise FraudCaseTransitionRejected

        now = self._clock()
        if now < case.updated_at:
            raise ValueError("case clock must not move backwards")
        audit = self._audit(
            tenant_id=tenant_id,
            actor=actor,
            action="fraud_case.status_changed",
            case_id=case.case_id,
            timestamp=now,
            request_id=request_id,
            correlation_id=correlation_id,
            metadata={
                "from_status": case.status.value,
                "to_status": target_status.value,
            },
        )
        updated = case.model_copy(
            update={
                "status": target_status,
                "updated_at": now,
                "audit_history": [*case.audit_history, audit],
            },
            deep=True,
        )
        if not self._repository.update(
            updated,
            tenant_id=tenant_id,
            expected_audit_count=len(case.audit_history),
        ):
            raise FraudCaseConcurrencyConflict
        return updated

    def _audit(
        self,
        *,
        tenant_id: str,
        actor: str,
        action: str,
        case_id: str,
        timestamp: datetime,
        request_id: str | None,
        correlation_id: str | None,
        metadata: dict[str, str],
    ) -> AuditEvent:
        return AuditEvent(
            audit_id=self._audit_id_factory(),
            timestamp=timestamp,
            tenant_id=tenant_id,
            actor=actor,
            action=action,
            resource_type="fraud_case",
            resource_id=case_id,
            result=AuditResult.SUCCESS,
            request_id=request_id,
            correlation_id=correlation_id,
            metadata=metadata,
        )

    @staticmethod
    def _require_tenant(tenant_id: str) -> None:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("tenant_id must not be empty")

    @classmethod
    def _require_identity(cls, tenant_id: str, actor: str) -> None:
        cls._require_tenant(tenant_id)
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor must not be empty")
