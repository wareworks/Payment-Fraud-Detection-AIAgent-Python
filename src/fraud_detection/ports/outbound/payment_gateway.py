"""Application boundary for replaceable payment gateway implementations."""

from typing import Protocol

from fraud_detection.gateways.models import PaymentGatewayRequest, PaymentGatewayResult


class PaymentGatewayPort(Protocol):
    """Execute a payment gateway operation requested by an application."""

    def execute(self, request: PaymentGatewayRequest) -> PaymentGatewayResult: ...
