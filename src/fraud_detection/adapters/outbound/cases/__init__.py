"""Concrete fraud case repository adapters."""

from fraud_detection.adapters.outbound.cases.in_memory import (
    InMemoryFraudCaseRepository,
)

__all__ = ["InMemoryFraudCaseRepository"]
