"""SQLite-backed transaction history that survives restarts."""

import sqlite3
import threading
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from fraud_detection.ports.outbound import HistoryRecord

_SCHEMA = """
CREATE TABLE IF NOT EXISTS transaction_history (
    tenant_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    transaction_id TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    amount_minor INTEGER NOT NULL,
    currency TEXT NOT NULL,
    decision TEXT NOT NULL,
    device_id TEXT,
    ip_country TEXT,
    billing_country TEXT,
    PRIMARY KEY (tenant_id, transaction_id)
);
CREATE INDEX IF NOT EXISTS idx_history_customer
    ON transaction_history (tenant_id, customer_id, occurred_at);
"""


def _to_utc_text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


class SqliteTransactionHistory:
    """Stores one row per analyzed attempt; ISO UTC timestamps sort correctly."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(path, check_same_thread=False)
        with self._lock, self._connection:
            self._connection.executescript(_SCHEMA)

    def recent(
        self,
        tenant_id: str,
        customer_id: str,
        *,
        since: datetime,
        limit: int,
    ) -> Sequence[HistoryRecord]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT transaction_id, occurred_at, amount_minor, currency, "
                "decision, device_id, ip_country, billing_country "
                "FROM transaction_history "
                "WHERE tenant_id = ? AND customer_id = ? AND occurred_at >= ? "
                "ORDER BY occurred_at DESC LIMIT ?",
                (tenant_id, customer_id, _to_utc_text(since), limit),
            ).fetchall()
        return [
            HistoryRecord(
                transaction_id=row[0],
                occurred_at=datetime.fromisoformat(row[1]),
                amount_minor=row[2],
                currency=row[3],
                decision=row[4],
                device_id=row[5],
                ip_country=row[6],
                billing_country=row[7],
            )
            for row in rows
        ]

    def record(
        self,
        tenant_id: str,
        customer_id: str,
        record: HistoryRecord,
    ) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                "INSERT OR IGNORE INTO transaction_history "
                "(tenant_id, customer_id, transaction_id, occurred_at, "
                "amount_minor, currency, decision, device_id, ip_country, "
                "billing_country) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    tenant_id,
                    customer_id,
                    record.transaction_id,
                    _to_utc_text(record.occurred_at),
                    record.amount_minor,
                    record.currency,
                    record.decision,
                    record.device_id,
                    record.ip_country,
                    record.billing_country,
                ),
            )

    def has_history(self, tenant_id: str, customer_id: str) -> bool:
        with self._lock:
            row = self._connection.execute(
                "SELECT 1 FROM transaction_history "
                "WHERE tenant_id = ? AND customer_id = ? LIMIT 1",
                (tenant_id, customer_id),
            ).fetchone()
        return row is not None

    def close(self) -> None:
        with self._lock:
            self._connection.close()
