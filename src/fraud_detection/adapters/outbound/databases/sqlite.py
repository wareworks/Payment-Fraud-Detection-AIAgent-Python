"""Read-only SQLite adapter for the documented fraud-agent reference schema."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from fraud_detection.contracts.v1 import (
    CustomerContext,
    DeviceContext,
    PaymentContext,
)
from fraud_detection.domain import Money, RiskAssessment, RiskLevel, Transaction


def _validate_limit(limit: int) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be a positive integer")


def _json_string_tuple(value: str) -> tuple[str, ...]:
    decoded = json.loads(value)
    if not isinstance(decoded, list) or any(
        not isinstance(item, str) for item in decoded
    ):
        raise ValueError("stored risk-history fields must be JSON string lists")
    return tuple(decoded)


class _SQLiteReadRepository:
    def __init__(self, database_path: Path) -> None:
        self._uri = f"{database_path.resolve().as_uri()}?mode=ro"

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self._uri, uri=True)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
        finally:
            connection.close()


class _SQLiteTransactionRepository(_SQLiteReadRepository):
    def get_by_id(self, transaction_id: str) -> Transaction | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT transaction_id, customer_id, amount_minor, currency, occurred_at
                FROM fraud_agent_transactions
                WHERE transaction_id = ?
                """,
                (transaction_id,),
            ).fetchone()
        return _transaction_from_row(row) if row is not None else None

    def list_by_customer(
        self, customer_id: str, *, limit: int
    ) -> tuple[Transaction, ...]:
        _validate_limit(limit)
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT transaction_id, customer_id, amount_minor, currency, occurred_at
                FROM fraud_agent_transactions
                WHERE customer_id = ?
                ORDER BY julianday(occurred_at) DESC, transaction_id
                LIMIT ?
                """,
                (customer_id, limit),
            ).fetchall()
        return tuple(_transaction_from_row(row) for row in rows)


class _SQLiteCustomerRepository(_SQLiteReadRepository):
    def get_context(self, customer_id: str) -> CustomerContext | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT account_created_at, previous_transaction_count, metadata_json
                FROM fraud_agent_customers
                WHERE customer_id = ?
                """,
                (customer_id,),
            ).fetchone()
        if row is None:
            return None
        return CustomerContext.model_validate(
            {
                "account_created_at": row["account_created_at"],
                "previous_transaction_count": row["previous_transaction_count"],
                "metadata": json.loads(row["metadata_json"]),
            }
        )


class _SQLitePaymentRepository(_SQLiteReadRepository):
    def get_context(self, payment_id: str) -> PaymentContext | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT payment_method, gateway, merchant_id
                FROM fraud_agent_payments
                WHERE payment_id = ?
                """,
                (payment_id,),
            ).fetchone()
        if row is None:
            return None
        return PaymentContext.model_validate(
            {
                "payment_id": payment_id,
                "payment_method": row["payment_method"],
                "gateway": row["gateway"],
                "merchant_id": row["merchant_id"],
            }
        )


class _SQLiteDeviceRepository(_SQLiteReadRepository):
    def get_context(self, device_id: str) -> DeviceContext | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT fingerprint, first_seen_at, is_new
                FROM fraud_agent_devices
                WHERE device_id = ?
                """,
                (device_id,),
            ).fetchone()
        if row is None:
            return None
        is_new = row["is_new"]
        if is_new not in (None, 0, 1):
            raise ValueError("stored device is_new must be NULL, 0, or 1")
        return DeviceContext.model_validate(
            {
                "device_id": device_id,
                "fingerprint": row["fingerprint"],
                "first_seen_at": row["first_seen_at"],
                "is_new": None if is_new is None else bool(is_new),
            }
        )


class _SQLiteRiskHistoryRepository(_SQLiteReadRepository):
    def list_by_customer(
        self, customer_id: str, *, limit: int
    ) -> tuple[RiskAssessment, ...]:
        _validate_limit(limit)
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT transaction_id, risk_score, risk_level, reasons_json,
                       triggered_rule_ids_json
                FROM fraud_agent_risk_history
                WHERE customer_id = ?
                ORDER BY risk_history_id DESC
                LIMIT ?
                """,
                (customer_id, limit),
            ).fetchall()
        return tuple(
            RiskAssessment(
                transaction_id=row["transaction_id"],
                score=row["risk_score"],
                risk_level=RiskLevel(row["risk_level"]),
                reasons=_json_string_tuple(row["reasons_json"]),
                triggered_rule_ids=_json_string_tuple(
                    row["triggered_rule_ids_json"]
                ),
            )
            for row in rows
        )


def _transaction_from_row(row: sqlite3.Row) -> Transaction:
    return Transaction(
        transaction_id=row["transaction_id"],
        customer_id=row["customer_id"],
        amount=Money(
            amount_minor=row["amount_minor"],
            currency=row["currency"],
        ),
        occurred_at=datetime.fromisoformat(row["occurred_at"]),
    )


class SQLiteReadOnlyAdapter:
    """Expose read-only repositories over the fraud-agent SQLite schema."""

    def __init__(self, database_path: str | Path) -> None:
        path = Path(database_path)
        self._transactions = _SQLiteTransactionRepository(path)
        self._customers = _SQLiteCustomerRepository(path)
        self._payments = _SQLitePaymentRepository(path)
        self._devices = _SQLiteDeviceRepository(path)
        self._risk_history = _SQLiteRiskHistoryRepository(path)

    @property
    def transactions(self) -> _SQLiteTransactionRepository:
        return self._transactions

    @property
    def customers(self) -> _SQLiteCustomerRepository:
        return self._customers

    @property
    def payments(self) -> _SQLitePaymentRepository:
        return self._payments

    @property
    def devices(self) -> _SQLiteDeviceRepository:
        return self._devices

    @property
    def risk_history(self) -> _SQLiteRiskHistoryRepository:
        return self._risk_history
