# Event processing

The event boundary is provider-neutral. `contracts.v1.EventEnvelope` defines
a JSON-serializable v1 envelope with a typed event name, schema version,
event/correlation identifiers, timestamp, optional tenant/transaction
identifiers, and a JSON-compatible payload. Supported event names include
payment lifecycle, refund, chargeback, customer, login, device, payment-method,
and address-change events. Payload validation is currently generic JSON; no
event-specific payload schemas or business handlers are included.

`ports.outbound.EventProvider` separates `publish` and `claim` from broker
clients. A claimed delivery exposes its attempt count and must be acknowledged,
retried, or rejected. `application.EventConsumer.consume_one()` handles at
most one delivery per call and delegates the event to an injected
`EventHandler`. The in-memory adapter is FIFO, deterministic, thread-safe, and
has bounded pending and observation history (`max_pending` and
`history_limit`, both defaulting to 1,000).
The consumer bounds active handler calls with `max_concurrency` (default 8);
when all slots are occupied, `consume_one()` returns `BUSY` without claiming
another delivery.

## Retry and idempotency

Handlers request retries only by raising `EventProcessingFailure` with a safe
failure code and `retryable=True`. The consumer uses a finite total-attempt
limit (`max_attempts`, default 3); non-retryable failures and exhausted
attempts are rejected. Retries return to the queue tail and increment the
attempt number. If a retry cannot fit in a full queue, the provider rejects
the delivery explicitly. Unexpected handler exceptions are rejected with the
generic code `handler_error` and propagate to the caller; they are not silently
retried.

The consumer protects idempotency state with per-event locks. It processes an
event ID only once for a matching serialized envelope; duplicate deliveries
are acknowledged, while reuse of an ID with different content is rejected.
Object key ordering in JSON payloads does not change the idempotency
fingerprint.
The bounded in-memory idempotency table defaults to 10,000 distinct event IDs.
When full, new IDs are rejected rather than processed without deduplication.
These records are volatile and are not shared across processes.

Events retain their `correlation_id` as supplied. The in-memory provider
claims queued events in FIFO order; retries go to the tail. With multiple
concurrent consumers, handler completion order is not guaranteed. No
per-transaction ordering guarantee is implemented.

## Supported scope and limits

Only the in-memory provider is implemented and tested. Kafka/Redpanda,
RabbitMQ, Redis Streams, durable acknowledgements, leases, replay protection,
dead-letter persistence, distributed idempotency, and event-specific payload
validation are not implemented. The consumer is not wired to the transaction
analysis pipeline, notification service, or payment-action port. This phase
does not claim production message-broker support.
