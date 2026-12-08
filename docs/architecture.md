# Architecture

The fraud engine is a standalone Python library. Its core must not import or
depend on a host application's source code, persistence implementation,
payment gateway, cloud SDK, or vendor-specific API.

## Package boundaries

- `domain` contains fraud concepts and policies. It has no infrastructure or
  application-framework dependencies.
- `application` coordinates use cases using domain behavior and declared
  ports. It does not communicate with external systems directly.
- `application.TransactionAdvisoryService` optionally requests schema-bound,
  minimized, untrusted recommendations through `AdvisoryModelPort`; it clamps
  recommendations to deterministic policy and routes failures to manual
  review. The optional `adapters.outbound.llm.OllamaTransactionAdvisor` is a
  loopback-only demo adapter, not part of the core runtime dependency set.
- `rules` contains deterministic, configurable rules that evaluate domain
  transactions against supplied context.
- `scoring` assigns configured weights and risk levels to rule findings.
- `policy` maps risk assessments to decisions and recommendations without
  executing payment actions.
- `application.FraudCaseService` owns tenant-scoped case creation and lifecycle
  transitions; `ports.outbound.FraudCaseRepository` isolates storage.
- `adapters.outbound.cases` currently contains a thread-safe in-memory case
  repository for tests and local demos only.
- `ports.inbound` defines contracts for invoking use cases; `ports.outbound`
  defines contracts for external capabilities required by those use cases.
- `contracts.v1` contains the public, versioned JSON integration models.
- `api` is an outer FastAPI adapter that validates those contracts and invokes
  the application pipeline through dependency injection.
- `adapters.outbound.actions` contains the mock-only payment-action adapter.
- `ports.outbound.PaymentGatewayPort` is separate from the payment-action
  boundary; `adapters.outbound.gateways` currently contains only a synthetic
  in-memory gateway simulator.
- `notifications` routes alert events through provider-neutral ports;
  `adapters.outbound.notifications` contains only an in-memory mock provider.
- `application.EventConsumer` processes one provider delivery at a time through
  the `EventProvider` port; `adapters.outbound.events` currently contains only
  a bounded in-memory implementation.
- `ports.outbound` defines read-only repository interfaces for transaction,
  customer, payment, device, and risk-history lookups.
- `adapters.inbound` translates caller-specific inputs into inbound port
  calls. `adapters.outbound` implements outbound ports for particular
  integrations; the SQLite reference adapter implements database read ports
  without adding a database dependency to the fraud domain.

The dependency direction points inward: adapters depend on ports and
application contracts; application code depends on domain concepts and
abstract outbound ports; the domain remains independent. Integrations are
selected and wired by an outer composition layer, not discovered or imported
by the core.

## Automatic signal detection

`fraud_detection.detection.SignalEnricher` implements the application's
`SignalEnrichmentPort`. `TransactionAnalysisPipeline` calls it before assessment to
derive device, IP, velocity and amount signals from raw request facts, and after
assessment to record the attempt. It depends only on the `TransactionHistoryPort`
and `IpIntelligencePort` outbound ports; `adapters.outbound.history` (in-memory and
SQLite) and `adapters.outbound.ipintel` (static table) are the reference adapters.
`fraud_detection.defaults.build_default_pipeline` composes the whole agent. See
[detection.md](detection.md).

## Adding integrations

Define a small, typed contract at the port boundary based on the core's need.
Keep provider-specific request/response types, credentials, SDK clients, and
error translation inside the corresponding adapter. An implementation may
use a database, gateway, cloud service, or local/test substitute without
changing domain behavior or introducing that technology into the core's
runtime dependencies.

Contracts should be stable, explicit, and testable with simple fakes. Keep
transport schemas and host-application models outside the domain; translate
them at the inbound boundary. Avoid making a concrete adapter mandatory for
installing or importing the library.

## Transaction analysis pipeline

`application.TransactionAnalysisPipeline` maps a validated v1 request into
the framework-independent `Transaction`/`Money` domain values, then delegates
assessment to the injected `TransactionAssessmentPort`. The application
passes an immutable authenticated `AnalysisContext` per request and checks
that the returned decision preserves transaction, tenant, and correlation
identity. The
`RuleBasedTransactionAssessor` composes rules, scoring, and policy. The
FastAPI adapter injects this pipeline into the versioned analysis route;
transport concerns remain outside the application and domain layers. The
pipeline performs no persistence or payment actions. Port failures propagate
rather than being converted to a default decision.

The rule-based assessor selects a complete rule/scoring/policy component set
by authenticated tenant ID. Missing tenant configuration fails closed unless
the application explicitly enables shared components for a single-tenant
development setup. Request identity is passed as a call argument, never saved
on shared assessor/rule objects; tenant-specific component implementations
must remain safe for concurrent calls.

`rules.RuleEngine` evaluates an ordered collection of configured rule
implementations and returns findings only. It has no scoring, policy,
database, or payment-action behavior; each rule consumes the existing domain
transaction and portable request context.

`scoring.RiskScorer` and `policy.DecisionPolicy` are separate replaceable
services. `application.RuleBasedTransactionAssessor` composes them with the
rule engine and maps the result to the v1 response contract. Payment
recommendations stop at the application boundary; a later authorized adapter
must perform any external action.

The local demo may compose `TransactionAdvisoryService` around an
`AdvisoryModelPort`. Its Ollama adapter receives only a typed, minimized
feature set and has no payment/action port. Model responses remain untrusted,
are schema-validated, and cannot lower the deterministic recommendation. On
model errors the advisory becomes `MANUAL_REVIEW`; the deterministic policy
still controls the demo's mock gateway. See
`local-llm-advisory.md` for the local model and measured runtime limits.

The separate `PaymentActionPort` accepts an action and an explicit
action-bound authorization record. Its mock adapter has enforcement disabled
by default, records in-memory outcomes, and never invokes a real gateway or
host application. Policy recommendations and the analysis API do not invoke
this port.

`PaymentGatewayPort` models provider operations independently of action
authorization. Its `MockPaymentGateway` simulates lifecycle state and scripted
success/failure outcomes in memory; it is not wired to analysis or the action
adapter and makes no external calls. See [payment-gateway.md](payment-gateway.md)
for its state transitions and non-production limits.

The event consumer accepts an injected handler and does not couple event
delivery to fraud analysis or payment actions. Its process-local idempotency
state serializes duplicate event IDs, and retries require an explicit typed
retryable failure. The memory provider is a deterministic test/demo adapter,
not a durable broker; see [event-processing.md](event-processing.md).

Fraud case creation and updates use a tenant-scoped repository port. The
service owns allowed state transitions and appends minimized audit records;
the in-memory adapter scopes records and idempotency keys by tenant. Case API
routes require an API key statically bound to a tenant and actor. The shared
application key does not grant case access. See
[fraud-cases.md](fraud-cases.md) for the transition graph and non-durable
support limits.

## Database boundaries

Database consumers depend on repository ports rather than database drivers.
The SQLite reference adapter uses a documented fraud-agent-owned schema and
opens the database read-only. It is intended for synthetic development and
tests, not as an implicit mapping for a host application's tables. PostgreSQL,
SQL Server, and MongoDB do not yet have concrete adapters; see
`database-adapters.md` for current capability limits.

## Domain and wire contracts

Domain objects in `domain` represent core values and do not depend on the
wire format. The Pydantic models under `contracts.v1` define the versioned
JSON boundary for other applications and languages. Keep transport changes
backward-compatible within v1 where practical; introduce a new version for
breaking changes. Future adapters translate between these public contracts
and domain objects rather than making domain behavior depend on Pydantic or a
specific host application's model.

## Extending the skeleton

Add behavior incrementally with focused tests. Domain tests should not need
infrastructure; application tests should exercise use cases through fake
ports; adapter tests should verify translation and external integration
behavior independently. Add production dependencies only when a concrete
capability requires them, and keep adapter dependencies optional where
practical.
