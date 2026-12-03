"""Read-only repository ports for transaction and risk-history lookups."""

from typing import Protocol

from fraud_detection.contracts.v1 import (
    CustomerContext,
    DeviceContext,
    PaymentContext,
)
from fraud_detection.domain import RiskAssessment, Transaction


class TransactionRepository(Protocol):
    def get_by_id(self, transaction_id: str) -> Transaction | None: ...

    def list_by_customer(
        self, customer_id: str, *, limit: int
    ) -> tuple[Transaction, ...]: ...


class CustomerRepository(Protocol):
    def get_context(self, customer_id: str) -> CustomerContext | None: ...


class PaymentRepository(Protocol):
    def get_context(self, payment_id: str) -> PaymentContext | None: ...


class DeviceRepository(Protocol):
    def get_context(self, device_id: str) -> DeviceContext | None: ...


class RiskHistoryRepository(Protocol):
    def list_by_customer(
        self, customer_id: str, *, limit: int
    ) -> tuple[RiskAssessment, ...]: ...


class DatabaseAdapter(Protocol):
    """A provider-specific source of read-only fraud-context repositories."""

    @property
    def transactions(self) -> TransactionRepository: ...

    @property
    def customers(self) -> CustomerRepository: ...

    @property
    def payments(self) -> PaymentRepository: ...

    @property
    def devices(self) -> DeviceRepository: ...

    @property
    def risk_history(self) -> RiskHistoryRepository: ...
