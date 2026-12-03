"""Thread-safe in-memory fraud case repository for tests and local demos."""

from threading import Lock

from fraud_detection.contracts.v1 import FraudCase
from fraud_detection.ports.outbound.fraud_cases import (
    FraudCaseCreateOutcome,
    FraudCaseCreateResult,
)


class InMemoryFraudCaseRepository:
    """Keep tenant-scoped cases and creation idempotency state in process memory."""

    def __init__(self) -> None:
        self._cases: dict[tuple[str, str], FraudCase] = {}
        self._idempotency: dict[tuple[str, str], tuple[str, str]] = {}
        self._lock = Lock()

    def create(
        self,
        case: FraudCase,
        *,
        tenant_id: str,
        idempotency_key: str,
        request_fingerprint: str,
    ) -> FraudCaseCreateResult:
        if case.tenant_id != tenant_id:
            raise ValueError("case tenant does not match repository scope")
        if not idempotency_key.strip() or not request_fingerprint:
            raise ValueError("idempotency data must not be empty")

        tenant_key = (tenant_id, idempotency_key)
        case_key = (tenant_id, case.case_id)
        with self._lock:
            previous = self._idempotency.get(tenant_key)
            if previous is not None:
                previous_fingerprint, previous_case_id = previous
                if previous_fingerprint != request_fingerprint:
                    return FraudCaseCreateResult(
                        FraudCaseCreateOutcome.CONFLICT,
                        None,
                    )
                previous_case = self._cases.get((tenant_id, previous_case_id))
                if previous_case is None:
                    raise RuntimeError("case idempotency index is inconsistent")
                return FraudCaseCreateResult(
                    FraudCaseCreateOutcome.REPLAYED,
                    previous_case.model_copy(deep=True),
                )
            if case_key in self._cases:
                return FraudCaseCreateResult(FraudCaseCreateOutcome.CONFLICT, None)

            stored_case = case.model_copy(deep=True)
            self._cases[case_key] = stored_case
            self._idempotency[tenant_key] = (request_fingerprint, case.case_id)
            return FraudCaseCreateResult(
                FraudCaseCreateOutcome.CREATED,
                stored_case.model_copy(deep=True),
            )

    def get_by_id(self, tenant_id: str, case_id: str) -> FraudCase | None:
        with self._lock:
            case = self._cases.get((tenant_id, case_id))
            return case.model_copy(deep=True) if case is not None else None

    def update(
        self,
        case: FraudCase,
        *,
        tenant_id: str,
        expected_audit_count: int,
    ) -> bool:
        if case.tenant_id != tenant_id:
            return False
        key = (tenant_id, case.case_id)
        with self._lock:
            current = self._cases.get(key)
            if (
                current is None
                or len(current.audit_history) != expected_audit_count
            ):
                return False
            self._cases[key] = case.model_copy(deep=True)
            return True
