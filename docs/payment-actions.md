# Payment action boundary

The risk scorer and `PolicyEngine` produce recommendations only. They do not
invoke `PaymentActionPort`, authorize a payment operation, or access a gateway.
The action port is a separate outbound boundary for a later explicitly
authorized application workflow.

## Mock-only execution

`MockPaymentActionAdapter` uses an in-process executor and has
`enforcement_enabled=False` by default. When disabled, calls return
`DISABLED`, preserve the `REQUESTED` action state, and make zero executor
attempts. Enabling this flag only permits the mock adapter to run; it does not
enable any production enforcement.

Execution additionally requires a `PaymentActionAuthorization` matching the
action ID, transaction ID, idempotency key, and correlation ID. The record
also identifies the authorization actor and time. It is an explicit boundary
value—not an authentication or authorization implementation. A trusted
application must create it only after its own policy and approval checks.
Missing or mismatched grants are rejected before the mock executor runs.

The default mock executor is a no-op acknowledgment. It does not update a
payment, call a real gateway, access a host application, or persist outcomes.
An injected `MockActionExecutor` exists for controlled tests and local
simulation only; it must not be used to connect real financial systems.

## Outcomes and idempotency

`PaymentActionResult` carries the original action identifiers, status,
outcome, attempts, completion time, authorization reference, and failure
code. Executed actions transition from `REQUESTED` to `SUCCEEDED` or
`FAILED`; disabled/rejected actions remain `REQUESTED`. The `idempotent_replay`
flag distinguishes a cached result from the first execution.

Idempotency and action-ID uniqueness are enforced in memory for the lifetime
of one adapter instance. Reusing an idempotency key for a different action or
reusing an action ID under another key is rejected. Final success, failure,
and timeout outcomes are cached to prevent duplicate mock execution. This
state is not durable or shared between workers, so it is not a production
idempotency store.

The mock passes `timeout_seconds` to its executor and interprets
`TimeoutError` as a timeout outcome. It retries timeouts and explicitly
retryable `MockActionFailure` exceptions up to the configured `max_retries`;
non-retryable mock failures stop immediately. Other programming errors
propagate rather than being converted to success or a fabricated result.
Because this adapter performs no network I/O, it does not forcibly interrupt
a blocked custom executor. A real gateway adapter must use that client's
enforced timeout and durable idempotency mechanism.
