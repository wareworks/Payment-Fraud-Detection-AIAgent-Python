"""Concrete outbound event adapters."""

from fraud_detection.adapters.outbound.events.memory import (
    EventQueueFull,
    InMemoryEventProvider,
)

__all__ = ["EventQueueFull", "InMemoryEventProvider"]
