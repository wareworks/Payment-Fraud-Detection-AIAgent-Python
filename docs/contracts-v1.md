# Integration contract v1

The version 1 contract is defined in
`fraud_detection.contracts.v1`. It is a language-neutral JSON boundary,
separate from any host application's models. The FastAPI adapter accepts and
returns these models for the transaction-analysis endpoint.

## Transaction request

`TransactionRequest` requires transaction and customer identifiers, a
positive integer `amount_minor`, a three-letter uppercase currency code, a
timezone-aware `timestamp`, and a `context` containing payment details.
An optional `tenant_id` is an assertion only: the API derives tenant identity
from the authenticated credential and rejects a mismatch.
Amounts use minor currency units so integrations do not need to exchange
binary floating-point monetary values.

```json
{
  "transaction_id": "TXN-12345",
  "tenant_id": "tenant-a",
  "customer_id": "CUS-100",
  "amount_minor": 7500000,
  "currency": "INR",
  "timestamp": "2026-12-03T12:00:00Z",
  "context": {
    "payment": {
      "payment_method": "card",
      "gateway": "mock"
    },
    "customer": {},
    "device": {},
    "ip": {},
    "location": {},
    "metadata": {}
  }
}
```

Customer, device, IP, location, and metadata details are optional context;
their fields are not tied to a particular application's schema. IP address
and device identifiers should be minimized or tokenized by the integration
when raw values are not needed.

## Assessment and action models

- `RiskAssessment` contains a bounded 0–100 score, a risk level, explanatory
  reasons, triggered rule identifiers, an optional authenticated tenant ID,
  and an assessment timestamp.
- `FraudDecision` records `ALLOW`, `REVIEW`, `HOLD`, `BLOCK`, or `RELEASE`,
  references the assessment, carries its authenticated tenant ID and
  correlation ID when available, and includes a recommended action.
- `PaymentAction` describes a requested action and its status.
  `PaymentActionResult` records the execution outcome, attempts, authorization
  reference, timestamps, and idempotent-replay flag.
- `FraudCase`, `AlertEvent`, and `AuditEvent` represent case, notification,
  and audit data respectively. They do not imply persistence or delivery.
  Notification routing and mock delivery outcomes are documented in
  [notifications.md](notifications.md).
- `EventEnvelope` is the versioned event transport shape. It provides typed
  event names, correlation metadata, and a JSON-compatible payload; its
  delivery and in-memory processing semantics are documented in
  [event-processing.md](event-processing.md).
- `FraudCaseCreateRequest` and `FraudCaseStatusUpdateRequest` are the
  tenant-neutral v1 inputs for the case-management boundary. The tenant,
  actor, lifecycle, and audit fields are injected by the service; see
  [fraud-cases.md](fraud-cases.md).

All timestamps require an explicit UTC offset. JSON models reject invalid
known field values; unknown properties are ignored to allow additive fields
to be introduced without breaking tolerant v1 consumers. Breaking field
meaning or removing/renaming required fields requires a new contract version.
Use `model_dump(mode="json")` or `model_dump_json()` for wire serialization.

The application pipeline accepts `TransactionRequest` and delegates to an
injected assessment port. Its configurable assessment composition evaluates
rules, scores findings, and returns a policy decision. The HTTP adapter and
routes are described in [api.md](api.md). Read-only repository ports and the
SQLite reference adapter are documented in [database-adapters.md](database-adapters.md);
they are not yet integrated into analysis. General database integrations,
alert delivery, and real payment action execution are not implemented. The
mock-only action port and adapter are described in [payment-actions.md](payment-actions.md).
