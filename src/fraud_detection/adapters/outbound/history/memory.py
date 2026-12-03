"""Thread-safe in-memory transaction history, for tests and ephemeral runs."""

import threading
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime

from fraud_detection.ports.outbound import HistoryRecord


class InMemoryTransactionHistory:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[tuple[str, str], dict[str, HistoryRecord]] = defaultdict(
            dict
        )

    def recent(
        self,
        tenant_id: str,
        customer_id: str,
        *,
        since: datetime,
        limit: int,
    ) -> Sequence[HistoryRecord]:
        with self._lock:
            records = list(self._records[(tenant_id, customer_id)].values())
        matching = [record for record in records if record.occurred_at >= since]
        matching.sort(key=lambda record: record.occurred_at, reverse=True)
        return matching[:limit]

    def record(
        self,
        tenant_id: str,
        customer_id: str,
        record: HistoryRecord,
    ) -> None:
        with self._lock:
            self._records[(tenant_id, customer_id)].setdefault(
                record.transaction_id, record
            )
