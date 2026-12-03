from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from fraud_detection.adapters.outbound import InMemoryFraudCaseRepository
from fraud_detection.application import (
    FraudCaseIdempotencyConflict,
    FraudCaseNotFound,
    FraudCaseService,
    FraudCaseTransitionRejected,
)
from fraud_detection.contracts.v1 import (
    DecisionType,
    FraudCaseCreateRequest,
    FraudCaseStatus,
    RiskAssessment,
    RiskLevel,
)
from fraud_detection.ports.outbound import FraudCaseCreateOutcome, FraudCaseCreateResult

_NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)


def build_request(transaction_id: str = "txn-1") -> FraudCaseCreateRequest:
    return FraudCaseCreateRequest(
        transaction_id=transaction_id,
        risk_assessment=RiskAssessment(
            transaction_id=transaction_id,
            risk_score=91,
            risk_level=RiskLevel.CRITICAL,
            reasons=["Synthetic velocity signal"],
            triggered_rule_ids=["R001"],
            assessed_at=_NOW,
        ),
        decision=DecisionType.HOLD,
        evidence=[{"source": "synthetic"}],
    )


def build_service() -> FraudCaseService:
    ticks = 0
    audit_ids = 0

    def clock() -> datetime:
        nonlocal ticks
        ticks += 1
        return _NOW + timedelta(seconds=ticks)

    def audit_id_factory() -> str:
        nonlocal audit_ids
        audit_ids += 1
        return f"audit-{audit_ids}"

    case_ids = iter(("case-1", "case-2", "case-3"))
    return FraudCaseService(
        InMemoryFraudCaseRepository(),
        clock=clock,
        case_id_factory=lambda: next(case_ids),
        audit_id_factory=audit_id_factory,
    )


def create_case(
    service: FraudCaseService,
    *,
    tenant_id: str = "tenant-a",
    request: FraudCaseCreateRequest | None = None,
    idempotency_key: str = "create-1",
) -> FraudCaseCreateResult:
    return service.create_case(
        request or build_request(),
        tenant_id=tenant_id,
        actor="analyst-1",
        idempotency_key=idempotency_key,
        request_id="request-1",
        correlation_id="correlation-1",
    )


def test_case_lifecycle_audits_each_allowed_transition() -> None:
    service = build_service()
    created = create_case(service)
    case = created.case
    assert case is not None
    assert case.status is FraudCaseStatus.OPEN
    assert len(case.audit_history) == 1
    assert case.audit_history[0].action == "fraud_case.created"

    transitions = (
        FraudCaseStatus.INVESTIGATING,
        FraudCaseStatus.ESCALATED,
        FraudCaseStatus.INVESTIGATING,
        FraudCaseStatus.CONFIRMED_FRAUD,
        FraudCaseStatus.RESOLVED,
    )
    for target in transitions:
        case = service.transition_case(
            case.case_id,
            target,
            tenant_id="tenant-a",
            actor="analyst-2",
            request_id="request-update",
            correlation_id="correlation-update",
        )

    assert case.status is FraudCaseStatus.RESOLVED
    assert len(case.audit_history) == 1 + len(transitions)
    audit = case.audit_history[-1]
    assert audit.action == "fraud_case.status_changed"
    assert audit.tenant_id == "tenant-a"
    assert audit.actor == "analyst-2"
    assert audit.request_id == "request-update"
    assert audit.correlation_id == "correlation-update"
    assert audit.metadata == {
        "from_status": "CONFIRMED_FRAUD",
        "to_status": "RESOLVED",
    }


def test_invalid_transitions_are_rejected_without_audit_changes() -> None:
    service = build_service()
    created = create_case(service).case
    assert created is not None

    with pytest.raises(FraudCaseTransitionRejected):
        service.transition_case(
            created.case_id,
            FraudCaseStatus.RESOLVED,
            tenant_id="tenant-a",
            actor="analyst-1",
        )

    persisted = service.get_case(created.case_id, tenant_id="tenant-a")
    assert len(persisted.audit_history) == 1


def test_same_status_update_is_idempotent_and_resolved_case_is_terminal() -> None:
    service = build_service()
    case = create_case(service).case
    assert case is not None

    unchanged = service.transition_case(
        case.case_id,
        FraudCaseStatus.OPEN,
        tenant_id="tenant-a",
        actor="analyst-1",
    )
    investigating = service.transition_case(
        case.case_id,
        FraudCaseStatus.INVESTIGATING,
        tenant_id="tenant-a",
        actor="analyst-1",
    )
    resolved = service.transition_case(
        case.case_id,
        FraudCaseStatus.RESOLVED,
        tenant_id="tenant-a",
        actor="analyst-1",
    )

    assert len(unchanged.audit_history) == 1
    assert len(investigating.audit_history) == 2
    assert len(resolved.audit_history) == 3
    with pytest.raises(FraudCaseTransitionRejected):
        service.transition_case(
            case.case_id,
            FraudCaseStatus.INVESTIGATING,
            tenant_id="tenant-a",
            actor="analyst-1",
        )


def test_false_positive_can_be_reopened_for_investigation() -> None:
    service = build_service()
    case = create_case(service).case
    assert case is not None

    for status in (
        FraudCaseStatus.INVESTIGATING,
        FraudCaseStatus.FALSE_POSITIVE,
        FraudCaseStatus.INVESTIGATING,
        FraudCaseStatus.RESOLVED,
    ):
        case = service.transition_case(
            case.case_id,
            status,
            tenant_id="tenant-a",
            actor="analyst-1",
        )

    assert case.status is FraudCaseStatus.RESOLVED
    assert [audit.metadata.get("to_status") for audit in case.audit_history[1:]] == [
        "INVESTIGATING",
        "FALSE_POSITIVE",
        "INVESTIGATING",
        "RESOLVED",
    ]


def test_case_creation_is_idempotent_and_rejects_key_reuse() -> None:
    service = build_service()
    first = create_case(service)
    replay = create_case(service)

    assert first.outcome is FraudCaseCreateOutcome.CREATED
    assert replay.outcome is FraudCaseCreateOutcome.REPLAYED
    assert first.case == replay.case
    assert first.case is not None
    assert len(first.case.audit_history) == 1

    changed_request = build_request("txn-changed")
    with pytest.raises(FraudCaseIdempotencyConflict):
        create_case(service, request=changed_request)


def test_concurrent_duplicate_creates_return_one_case() -> None:
    service = FraudCaseService(
        InMemoryFraudCaseRepository(),
        clock=lambda: _NOW,
    )

    def create() -> FraudCaseCreateResult:
        return service.create_case(
            build_request(),
            tenant_id="tenant-a",
            actor="analyst-1",
            idempotency_key="create-race",
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = tuple(
            future.result(timeout=3)
            for future in (
                executor.submit(create),
                executor.submit(create),
            )
        )

    assert {result.outcome for result in results} == {
        FraudCaseCreateOutcome.CREATED,
        FraudCaseCreateOutcome.REPLAYED,
    }
    assert results[0].case is not None
    assert results[0].case == results[1].case


def test_case_reads_and_updates_are_scoped_to_tenant() -> None:
    service = build_service()
    tenant_a_case = create_case(service, tenant_id="tenant-a").case
    tenant_b_case = create_case(
        service,
        tenant_id="tenant-b",
    ).case
    assert tenant_a_case is not None
    assert tenant_b_case is not None

    with pytest.raises(FraudCaseNotFound):
        service.get_case(tenant_b_case.case_id, tenant_id="tenant-a")
    with pytest.raises(FraudCaseNotFound):
        service.transition_case(
            tenant_b_case.case_id,
            FraudCaseStatus.INVESTIGATING,
            tenant_id="tenant-a",
            actor="analyst-1",
        )

    assert (
        service.get_case(tenant_b_case.case_id, tenant_id="tenant-b").status
        is FraudCaseStatus.OPEN
    )
    assert (
        service.get_case(tenant_a_case.case_id, tenant_id="tenant-a").tenant_id
        == "tenant-a"
    )


def test_stale_case_update_is_rejected_by_audit_revision() -> None:
    repository = InMemoryFraudCaseRepository()
    service = FraudCaseService(repository, clock=lambda: _NOW)
    original = create_case(service).case
    assert original is not None

    service.transition_case(
        original.case_id,
        FraudCaseStatus.INVESTIGATING,
        tenant_id="tenant-a",
        actor="analyst-1",
    )
    stale = original.model_copy(
        update={"status": FraudCaseStatus.ESCALATED},
        deep=True,
    )

    assert not repository.update(
        stale,
        tenant_id="tenant-a",
        expected_audit_count=len(original.audit_history),
    )
