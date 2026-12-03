# Payment Fraud Detection Agent

A reusable, application-agnostic fraud detection engine. The core is designed
to remain independent of any host application's source code, database,
payment gateway, cloud provider, or vendor.

## Status

This repository is being built incrementally. Phases 1–5 establish the
package foundation, domain values, versioned v1 contracts, an
application-level transaction-analysis pipeline, configurable rules, weighted
risk scoring, and a separate policy service. Phase 6 adds a FastAPI transport
adapter for transaction analysis and health/readiness endpoints. Production
persistence, external integrations, and payment action execution remain in
progress. Phase 7 adds repository ports and a read-only SQLite reference
adapter; PostgreSQL, SQL Server, and MongoDB drivers/adapters are not yet
implemented. Phase 8 adds an explicitly authorized, in-memory mock
payment-action adapter. It is disabled by default and has no access to a real
gateway or host application. Phase 9 adds provider-neutral alert routing and
an in-memory mock notification provider; no external notification integration
is configured or implemented. Phase 10 adds a fail-closed API-key boundary for analysis
requests. Later hardening adds tenant-bound API keys and per-tenant
rule/scoring/policy component selection for analysis and cases. Shared-key
analysis requires an explicit single-tenant development opt-in. Roles, key
lifecycle management, dynamic tenant configuration, and deployment security
controls are not implemented. Phase 11 adds a
versioned event envelope, provider port, bounded in-memory provider, and
idempotent consumer with explicit retry outcomes. No external broker adapter
is implemented. Phase 12 adds tenant-scoped fraud case creation, reads, and
audited lifecycle transitions using an in-memory repository; persistence is
not durable and multi-tenant authentication requires a trusted, tenant-bound
API key. Phase 13 adds a provider-neutral gateway port and a
deterministic in-memory mock for authorization, capture, holds, release,
blocking, refunds, and chargebacks. It uses synthetic references only and is
not connected to real payment providers or fraud decisions.

## Requirements

- Docker Engine or Docker Desktop with Compose v2 and a browser to run the
  local demo; no host Python installation is required.
- Python 3.12 or newer for source development and running the package outside
  Docker.

The Docker-first demo setup, persistence, health checks, optional connection
to an existing Ollama service, smoke check, and teardown steps are documented
in [docs/local-demo.md](docs/local-demo.md).

## Development

Create and activate a virtual environment, then install the development
dependencies:

```shell
python -m venv .venv
python -m pip install -e ".[api,dev]"
```

Run the configured checks:

```shell
pytest
ruff check .
mypy src tests
```

## Architecture

See [docs/architecture.md](docs/architecture.md) for the dependency rules,
package boundaries, and guidance for adding future contracts and adapters.
The v1 JSON contract is documented in [docs/contracts-v1.md](docs/contracts-v1.md).
The REST endpoints and app composition are documented in [docs/api.md](docs/api.md).
Repository ports, SQLite's reference schema, and current database support are
documented in [docs/database-adapters.md](docs/database-adapters.md).
Mock-only payment-action semantics are documented in
[docs/payment-actions.md](docs/payment-actions.md).
Provider-neutral notification routing and outcomes are documented in
[docs/notifications.md](docs/notifications.md).
The provider-neutral event contract and in-memory processing limits are
documented in [docs/event-processing.md](docs/event-processing.md).
Fraud case lifecycle, audit, and tenant-boundary limits are documented in
[docs/fraud-cases.md](docs/fraud-cases.md).
The mock-only payment gateway boundary and its in-memory state transitions are
documented in [docs/payment-gateway.md](docs/payment-gateway.md).
The local synthetic-only web demo, scenarios, and run instructions are
documented in [docs/local-demo.md](docs/local-demo.md).
The local Ollama advisory, selected model, safety boundary, smoke test, and
measured runtime limits are documented in
[docs/local-llm-advisory.md](docs/local-llm-advisory.md).
The initial rule set and configuration are documented in
[docs/fraud-rules.md](docs/fraud-rules.md).
Scoring bands and policy thresholds are documented in
[docs/risk-scoring-policy.md](docs/risk-scoring-policy.md).