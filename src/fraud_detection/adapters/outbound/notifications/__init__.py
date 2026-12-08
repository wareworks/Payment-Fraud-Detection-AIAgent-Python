"""Local notification providers for development and tests."""

from fraud_detection.adapters.outbound.notifications.mock import (
    MockNotificationProvider,
)

__all__ = ["MockNotificationProvider"]
