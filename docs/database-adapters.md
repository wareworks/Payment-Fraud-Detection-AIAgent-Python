# Database adapters and repositories

The application depends on read-only repository ports in
`fraud_detection.ports.outbound`. Adapters translate a provider's records into
portable fraud-domain or v1 context models. The core does not import database
drivers, credentials, connection strings, or provider-specific models.

## Repository ports

- `TransactionRepository` retrieves one transaction or bounded customer
  transaction history.
- `CustomerRepository` retrieves a customer context snapshot.
- `PaymentRepository` retrieves a payment context snapshot.
- `DeviceRepository` retrieves a device context snapshot.
- `RiskHistoryRepository` retrieves bounded risk history for a customer.
- `DatabaseAdapter` groups those repositories for composition by an outer
  application.

These are read interfaces only. No port supports inserting, updating, or
deleting host application data. The analysis pipeline does not yet consume
these repositories; integration into historical rule evaluation is a later
increment.

## Current database capability

| Provider | Status |
| --- | --- |
| SQLite | Read-only reference adapter implemented using Python's standard library |
| PostgreSQL | No concrete adapter or driver implemented |
| SQL Server | No concrete adapter or driver implemented |
| MongoDB | No concrete adapter or driver implemented |

The repository ports are provider-neutral, but that does not mean every
provider is currently supported. The PostgreSQL, SQL Server, and MongoDB
entries are future adapter targets only.

## SQLite reference adapter

`SQLiteReadOnlyAdapter` reads a small fraud-agent-owned reference schema. It
does not create tables, run migrations, or assume a host application's schema.
The database must already contain:

- `fraud_agent_transactions`: `transaction_id`, `customer_id`,
  `amount_minor`, `currency`, `occurred_at`
- `fraud_agent_customers`: `customer_id`, `account_created_at`,
  `previous_transaction_count`, `metadata_json`
- `fraud_agent_payments`: `payment_id`, `payment_method`, `gateway`,
  `merchant_id`
- `fraud_agent_devices`: `device_id`, `fingerprint`, `first_seen_at`, `is_new`
- `fraud_agent_risk_history`: `risk_history_id`, `customer_id`,
  `transaction_id`, `risk_score`, `risk_level`, `reasons_json`,
  `triggered_rule_ids_json`

Timestamps must be ISO 8601 strings with an explicit UTC offset. JSON columns
must contain the corresponding object or string-list values. The test suite
creates these tables in temporary databases and inserts synthetic records.
Store only minimized, tokenized context; never include CVV, full card numbers,
credentials, access tokens, or other unnecessary sensitive data.

The adapter opens SQLite using `mode=ro`, uses bound parameters for values,
and validates requested history limits. It performs no schema creation or
write operations. Other schema layouts require a separate mapping adapter;
do not point this reference adapter at arbitrary host tables.

No PostgreSQL, SQL Server, MongoDB, or SQLite driver dependency is added to
the fraud core. SQLite support uses the Python standard library. Provider
adapters should remain optional and must use least-privilege read-only
credentials when they are implemented.
