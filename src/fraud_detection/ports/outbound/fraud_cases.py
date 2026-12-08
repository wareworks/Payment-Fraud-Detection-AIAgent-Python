"""Tenant-scoped persistence port for fraud cases."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from fraud_detection.contracts.v1 import FraudCase


class FraudCaseCreateOutcome(StrEnum):
    CREATED = "CREATED"
    REPLAYED = "REPLAYED"
    CONFLICT = "CONFLICT"


@dataclass(frozen=True)
class FraudCaseCreateResult:
    outcome: FraudCaseCreateOutcome
    case: FraudCase | None


class FraudCaseRepository(Protocol):
    """All case reads and writes are scoped by the caller's tenant ID."""

    def create(
        self,
        case: FraudCase,
        *,
        tenant_id: str,
        idempotency_key: str,
        request_fingerprint: str,
    ) -> FraudCaseCreateResult: ...

    def get_by_id(self, tenant_id: str, case_id: str) -> FraudCase | None: ...

    def update(
        self,
        case: FraudCase,
        *,
        tenant_id: str,
        expected_audit_count: int,
    ) -> bool: ...
