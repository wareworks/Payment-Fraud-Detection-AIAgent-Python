# Mock payment gateway

`PaymentGatewayPort` defines the application-facing boundary for gateway
operations. `MockPaymentGateway` is a deterministic, in-memory implementation
for tests and local synthetic demonstrations. It has no network client,
credentials, persistence, or provider integration, and it is not connected to
fraud analysis or the separately authorized `PaymentActionPort`.

## Supported simulation

Requests contain a payment and transaction reference, currency, correlation
ID, idempotency key, operation, and only the amount/payment-method reference
needed for that operation. Authorization accepts only a synthetic reference
with the `mock_pm_` prefix. The boundary does not accept card numbers, CVVs, or
other payment credentials.

The adapter simulates authorization, capture, hold, release, block, refund,
and chargeback. A payment must be authorized before other operations. Holds
can be released to restore the prior authorized state or blocked; capture is
allowed only from the authorized state and cannot exceed its authorized
amount. Refunds are allowed after capture, are bounded by the remaining
captured amount, and expose partial/full refund status. Chargeback is allowed
after capture or refund. Invalid transitions return a typed rejection without
changing payment state.

Pass `scripted_failures` to the adapter to configure finite, per-operation
failure codes for deterministic scenarios. A failed authorization records a
failed mock payment; a failure of a later operation leaves the existing
payment state unchanged. Programming errors are not converted into simulated
successes.

## Idempotency and limits

Results are cached by idempotency key for the lifetime of one adapter
instance. Replaying the same request returns the original result with
`idempotent_replay=True`; reusing a key for different request data returns
`idempotency_conflict`. Request fingerprints are stored as digests, not as
serialized request payloads. Payment state and idempotency records are protected
against concurrent calls within the process, but are volatile, unbounded, and
not shared across workers or restarts.

The mock gateway is not a production payment integration and must not be used
to authorize, capture, hold, block, refund, or otherwise affect real payments.
A production provider requires a separately reviewed adapter, durable
idempotency, provider-enforced timeouts, credential management, and its own
security and operational controls.
