import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fraud_detection.adapters.outbound.databases import SQLiteReadOnlyAdapter
from fraud_detection.contracts.v1 import CustomerContext, DeviceContext, PaymentContext
from fraud_detection.domain import Money, RiskAssessment, RiskLevel, Transaction
from fraud_detection.ports.outbound import DatabaseAdapter


@pytest.fixture
def reference_database(tmp_path: Path) -> Path:
    path = tmp_path / "synthetic-fraud-history.sqlite"
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE fraud_agent_transactions (
            transaction_id TEXT PRIMARY KEY,
            customer_id TEXT NOT NULL,
            amount_minor INTEGER NOT NULL,
            currency TEXT NOT NULL,
            occurred_at TEXT NOT NULL
        );
        CREATE TABLE fraud_agent_customers (
            customer_id TEXT PRIMARY KEY,
            account_created_at TEXT,
            previous_transaction_count INTEGER,
            metadata_json TEXT NOT NULL
        );
        CREATE TABLE fraud_agent_payments (
            payment_id TEXT PRIMARY KEY,
            payment_method TEXT NOT NULL,
            gateway TEXT,
            merchant_id TEXT
        );
        CREATE TABLE fraud_agent_devices (
            device_id TEXT PRIMARY KEY,
            fingerprint TEXT,
            first_seen_at TEXT,
            is_new INTEGER
        );
        CREATE TABLE fraud_agent_risk_history (
            risk_history_id INTEGER PRIMARY KEY,
            customer_id TEXT NOT NULL,
            transaction_id TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            reasons_json TEXT NOT NULL,
            triggered_rule_ids_json TEXT NOT NULL
        );
        INSERT INTO fraud_agent_transactions VALUES
            ('txn-old', 'customer-1', 12500, 'USD', '2026-12-02T10:00:00+00:00'),
            ('txn-new', 'customer-1', 25000, 'USD', '2026-12-02T11:00:00+02:00');
        INSERT INTO fraud_agent_customers VALUES
            ('customer-1', '2024-01-01T00:00:00+00:00', 12, '{"segment":"demo"}');
        INSERT INTO fraud_agent_payments VALUES
            ('payment-1', 'card', 'mock', 'merchant-1');
        INSERT INTO fraud_agent_devices VALUES
            ('device-1', 'fingerprint-token', '2026-11-30T12:00:00+00:00', 1);
        INSERT INTO fraud_agent_risk_history VALUES
            (1, 'customer-1', 'txn-old', 45, 'ELEVATED',
             '["Unusual amount"]', '["R002"]'),
            (2, 'customer-1', 'txn-new', 85, 'CRITICAL',
             '["Suspicious device"]', '["R006"]');
        """
    )
    connection.commit()
    connection.close()
    return path


def test_sqlite_adapter_reads_transaction_history_read_only(
    reference_database: Path,
) -> None:
    adapter: DatabaseAdapter = SQLiteReadOnlyAdapter(reference_database)

    transaction = adapter.transactions.get_by_id("txn-old")
    history = adapter.transactions.list_by_customer("customer-1", limit=1)

    assert transaction == Transaction(
        transaction_id="txn-old",
        customer_id="customer-1",
        amount=Money(amount_minor=12500, currency="USD"),
        occurred_at=datetime(2026, 12, 2, 10, 0, tzinfo=UTC),
    )
    assert history[0].transaction_id == "txn-old"
    assert adapter.transactions.get_by_id("missing") is None


def test_sqlite_adapter_maps_context_repositories(
    reference_database: Path,
) -> None:
    adapter = SQLiteReadOnlyAdapter(reference_database)

    assert adapter.customers.get_context("customer-1") == CustomerContext(
        account_created_at=datetime(2024, 1, 1, tzinfo=UTC),
        previous_transaction_count=12,
        metadata={"segment": "demo"},
    )
    assert adapter.payments.get_context("payment-1") == PaymentContext(
        payment_id="payment-1",
        payment_method="card",
        gateway="mock",
        merchant_id="merchant-1",
    )
    assert adapter.devices.get_context("device-1") == DeviceContext(
        device_id="device-1",
        fingerprint="fingerprint-token",
        first_seen_at=datetime(2026, 11, 30, 12, 0, tzinfo=UTC),
        is_new=True,
    )
    assert adapter.customers.get_context("missing") is None
    assert adapter.payments.get_context("missing") is None
    assert adapter.devices.get_context("missing") is None


def test_sqlite_adapter_reads_bounded_risk_history(
    reference_database: Path,
) -> None:
    adapter = SQLiteReadOnlyAdapter(reference_database)

    assert adapter.risk_history.list_by_customer("customer-1", limit=1) == (
        RiskAssessment(
            transaction_id="txn-new",
            score=85,
            risk_level=RiskLevel.CRITICAL,
            reasons=("Suspicious device",),
            triggered_rule_ids=("R006",),
        ),
    )
    assert adapter.risk_history.list_by_customer("unknown", limit=1) == ()


def test_sqlite_adapter_validates_limits_and_binds_query_values(
    reference_database: Path,
) -> None:
    adapter = SQLiteReadOnlyAdapter(reference_database)

    with pytest.raises(ValueError, match="positive integer"):
        adapter.transactions.list_by_customer("customer-1", limit=0)

    assert adapter.transactions.get_by_id("' OR 1=1 --") is None


def test_sqlite_adapter_cannot_write_to_database(
    reference_database: Path,
) -> None:
    uri = f"{reference_database.resolve().as_uri()}?mode=ro"

    with sqlite3.connect(uri, uri=True) as connection:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            connection.execute(
                "INSERT INTO fraud_agent_transactions VALUES "
                "('txn-write', 'customer-1', 1, 'USD', '2026-12-01T00:00:00+00:00')"
            )


def test_sqlite_adapter_rejects_invalid_persisted_values(
    reference_database: Path,
) -> None:
    connection = sqlite3.connect(reference_database)
    connection.execute(
        "UPDATE fraud_agent_devices SET is_new = 2 WHERE device_id = 'device-1'"
    )
    connection.commit()
    connection.close()
    adapter = SQLiteReadOnlyAdapter(reference_database)

    with pytest.raises(ValueError, match="is_new must be NULL, 0, or 1"):
        adapter.devices.get_context("device-1")
