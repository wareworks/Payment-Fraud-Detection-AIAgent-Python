"""Contracts for capabilities the application core requires externally."""

from fraud_detection.ports.outbound.events import EventDelivery, EventProvider
from fraud_detection.ports.outbound.fraud_cases import (
    FraudCaseCreateOutcome,
    FraudCaseCreateResult,
    FraudCaseRepository,
)
from fraud_detection.ports.outbound.history import (
    HistoryRecord,
    IpIntelligence,
    IpIntelligencePort,
    TransactionHistoryPort,
)
from fraud_detection.ports.outbound.notifications import (
    NotificationProvider,
    NotificationProviderFailure,
)
from fraud_detection.ports.outbound.payment_actions import (
    PaymentActionAuthorization,
    PaymentActionPort,
)
from fraud_detection.ports.outbound.payment_gateway import PaymentGatewayPort
from fraud_detection.ports.outbound.repositories import (
    CustomerRepository,
    DatabaseAdapter,
    DeviceRepository,
    PaymentRepository,
    RiskHistoryRepository,
    TransactionRepository,
)

__all__ = [
    "CustomerRepository",
    "DatabaseAdapter",
    "DeviceRepository",
    "EventDelivery",
    "EventProvider",
    "FraudCaseCreateOutcome",
    "FraudCaseCreateResult",
    "FraudCaseRepository",
    "HistoryRecord",
    "IpIntelligence",
    "IpIntelligencePort",
    "PaymentRepository",
    "PaymentActionAuthorization",
    "PaymentActionPort",
    "PaymentGatewayPort",
    "NotificationProvider",
    "NotificationProviderFailure",
    "RiskHistoryRepository",
    "TransactionHistoryPort",
    "TransactionRepository",
]
