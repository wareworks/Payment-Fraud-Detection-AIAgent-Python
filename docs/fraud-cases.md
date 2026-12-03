# Fraud case management

The case service uses the existing v1 `FraudCase` model and a tenant-scoped
`FraudCaseRepository` port. `InMemoryFraudCaseRepository` is thread-safe and
supports idempotent creation and optimistic updates for tests and local demos;
it is process-local and non-durable. No database adapter or case listing API
is included.

## Lifecycle

New cases start in `OPEN`. Allowed transitions are:

| Current state | Allowed next states |
| --- | --- |
| `OPEN` | `INVESTIGATING`, `ESCALATED` |
| `INVESTIGATING` | `CONFIRMED_FRAUD`, `FALSE_POSITIVE`, `RESOLVED`, `ESCALATED` |
| `CONFIRMED_FRAUD` | `RESOLVED`, `ESCALATED` |
| `FALSE_POSITIVE` | `INVESTIGATING`, `RESOLVED` |
| `ESCALATED` | `INVESTIGATING`, `CONFIRMED_FRAUD`, `FALSE_POSITIVE`, `RESOLVED` |
| `RESOLVED` | none |

Repeating the current status is a no-op and does not append another audit
record. Invalid transitions are rejected. Each successful creation or status
change appends a tenant-scoped `AuditEvent` containing the actor, action,
request/correlation IDs when supplied, timestamp, and status-only metadata.
Case evidence and investigation details are not copied into audit metadata.
Integrations should minimize/tokenize case evidence and use non-PII actor IDs.

Creation requires an idempotency key scoped to the tenant. Repeating the same
key and request returns the existing case; reusing the key with different
request content conflicts. Repository keys and lookups include the tenant ID.
Reads and transitions for a case outside the current tenant return the same
not-found result as an unknown case. Updates use the current audit-history
length as an optimistic concurrency revision.

## API boundary

The API exposes only create, get-by-ID, and status-transition routes under
`/api/v1/fraud/cases`. These routes require a configured `TenantApiKey`, which
binds the key to `FraudCasePrincipal(tenant_id, actor)`. The shared application
key receives `403` for case routes. Tenant-bound keys can access both
tenant-scoped cases and analysis, where the analysis pipeline receives the
same authenticated identity. The request body and headers cannot choose the
tenant or actor. Missing API-key settings or case service configuration fail
closed with `503`; a missing/invalid key receives `401`.

Tenant key-to-identity mappings are static settings in this phase. Do not
reintroduce caller-supplied tenant headers as authorization; production
credential issuance, rotation, revocation, per-role authorization, and
durable identity management remain unimplemented.

This phase does not implement durable storage, role-based permissions, case
assignment workflows, evidence redaction, retention/deletion, or production
multi-tenant credential management.
