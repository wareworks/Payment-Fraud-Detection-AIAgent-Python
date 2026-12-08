# Payment Fraud Detection Agent

A reusable, application-agnostic fraud detection engine. The core is designed
to remain independent of any host application's source code, database,
payment gateway, cloud provider, or vendor.

## Current status: local prototype

This repository contains a reusable Python fraud-analysis core and a
Docker-first, synthetic-only web demo. The agent detects fraud on its own: a host
application sends raw facts (customer, amount, device, IP address, billing
country) and the agent derives the risk signals itself from the customer's history
and IP intelligence, then scores the payment and explains the result. It has seven
deterministic rules (high amount, new device, high-risk country, VPN or proxy, rapid
attempts, unusual amount for the customer, country mismatch), weighted scoring, a
policy layer, versioned request contracts, tenant-bound API authentication, case and
event-processing ports, and mock/reference adapters. The demo provides a payment
form, example payments, a score breakdown, a production-traffic simulator that
scores the agent against hidden fraud patterns, persisted synthetic history, and an
optional asynchronous Qwen3:8B advisory shown separately from the deterministic
decision. See [how detection works](docs/detection.md) and the
[review guide](docs/review-guide.md).

This is an early prototype for review, not an enterprise-ready fraud service.
The demo has no real payment gateway, email delivery, or production customer
data. Its model suggestion cannot authorize or execute payment actions; the
simulated payment result is controlled by deterministic policy and a mock
gateway. PostgreSQL/SQL Server/MongoDB, external event brokers and notification
providers, production identity/key lifecycle, deployment controls, a real
geolocation/VPN data feed, cross-customer linking, and calibrated production fraud
models are not implemented. The
case, alert, and audit adapters are in-memory; demo payment/event/outbox
records are local SQLite data. See the [architecture guide](docs/architecture.md)
and [demo limitations](docs/local-demo.md#safety-and-limitations).

## Get and run this branch

Clone the prototype branch:

```shell
git clone --branch wareworks-fraud-platform-foundation --single-branch https://github.com/wareworks/Python-PaymentFraudDetection-Agent.git
cd Python-PaymentFraudDetection-Agent
```

Run the local web demo with Docker Compose; the host needs Docker Compose v2
and a browser, not Python:

```shell
docker compose up --build
```

Open [http://127.0.0.1:8000/demo](http://127.0.0.1:8000/demo). The demo
application is built and run by this repository's `Dockerfile` and
`compose.yaml`; these files do not create or configure Ollama. Automatic LLM
advice expects the already-running host Ollama service and the `qwen3:8b`
model (`docker exec ollama ollama pull qwen3:8b`). Inference was measured at about 87 seconds cold and 19.7 seconds warm
on the inspected CPU-only Ollama setup, so advice is asynchronous and may be
slow. If Ollama is unavailable or returns invalid output, the UI falls back to
manual review. For setup, smoke checks, data persistence, model configuration,
and teardown, see [the local demo guide](docs/local-demo.md) and
[the local LLM guide](docs/local-llm-advisory.md).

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
How the agent derives signals from raw facts and how to use it in an application
is documented in [docs/detection.md](docs/detection.md); a 10-minute test
walkthrough is in [docs/review-guide.md](docs/review-guide.md).
The rule set and configuration are documented in
[docs/fraud-rules.md](docs/fraud-rules.md).
Scoring bands and policy thresholds are documented in
[docs/risk-scoring-policy.md](docs/risk-scoring-policy.md).