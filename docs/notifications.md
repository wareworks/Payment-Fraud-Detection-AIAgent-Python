# Notification routing

`NotificationService` routes v1 `AlertEvent` values to injected
`NotificationProvider` ports. It does not create alerts from fraud decisions,
and no policy or analysis code automatically dispatches notifications.

## Configuration and routing

`NotificationConfig` contains uniquely named channels and a retry count.
Each `NotificationChannelConfig` has:

- `channel_id`: opaque provider/channel identifier
- `enabled`: explicit opt-in; defaults to `false`
- `event_types`: exact event names; empty means any event
- `severities`: exact severities; empty means any severity

A channel matches only when both configured selectors match. To deliver,
the channel must also be enabled and a provider with that identifier must be
explicitly injected. Unmatched events return `NO_ROUTE`; disabled and
unconfigured channels return structured outcomes without attempting delivery.

See the root [config.example.yaml](../config.example.yaml). It is a YAML
example of the `NotificationConfig` shape; a YAML loader or general-purpose
application configuration loader is not included in this phase.

## Providers and safety

`MockNotificationProvider` records deliveries in memory and never contacts an
external system. No email, SMS, chat, webhook, push, or custom HTTP provider
is implemented. Channel identifiers are provider-neutral labels, not claims
that a provider integration exists. No credentials or external endpoints are
configured by default.

The mock provider can receive scripted `NotificationProviderFailure` values
to exercise retry and terminal-failure behavior. The service retries only
explicitly retryable provider failures, up to `max_retries`. Other exceptions
propagate rather than being reported as success.

## Outcomes and idempotency

Dispatch results include the alert ID, dispatch status, per-channel delivery
statuses, attempts, provider references, idempotency keys, completion time,
and failure codes. Per-channel keys are derived from alert and channel IDs.
Repeated dispatch of the same alert payload returns a cached result; reuse of
an alert ID with a different payload returns `CONFLICT` without sending.

The result cache and mock provider receipts are process-local and in-memory.
They are not durable or shared across instances; production delivery requires
a durable idempotency/outbox design in a later phase.
