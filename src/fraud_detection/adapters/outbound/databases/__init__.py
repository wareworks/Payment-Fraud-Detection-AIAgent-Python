"""Read-only database adapters and reference implementations."""

from fraud_detection.adapters.outbound.databases.sqlite import (
    SQLiteReadOnlyAdapter,
)

__all__ = ["SQLiteReadOnlyAdapter"]
