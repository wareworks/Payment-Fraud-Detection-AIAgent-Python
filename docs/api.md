# REST API

The FastAPI adapter exposes the public v1 contracts and delegates transaction
analysis to the existing application pipeline. The HTTP layer contains no
fraud rules, scoring logic, direct persistence, payment actions, or
notification behavior. Transaction analysis requires a configured API key.

Install the optional API dependencies with `pip install -e ".[api]"`. For
development and API tests, install `pip install -e ".[api,dev]"`.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/fraud/analyze` | Validate a v1 `TransactionRequest` and return a `FraudDecision` |
| `POST` | `/api/v1/fraud/cases` | Create a tenant-scoped case using `Idempotency-Key` |
| `GET` | `/api/v1/fraud/cases/{case_id}` | Get a case visible to the resolved tenant |
| `PATCH` | `/api/v1/fraud/cases/{case_id}/status` | Apply an allowed status transition |
| `GET` | `/health/live` | Process liveness |
| `GET` | `/health/ready` | Readiness of the injected analysis pipeline |

The API also publishes its generated OpenAPI document at `/openapi.json` and
interactive documentation at `/docs`.

### Analyze

When the app is composed with a `SignalEnricher` (the local demo and
`build_default_pipeline` do this), send raw facts only. Device novelty, IP country,
VPN/proxy, velocity and amount-versus-history signals are derived server-side and
any caller-supplied value for them is overwritten. See [detection.md](detection.md).

The request and response schemas are the `TransactionRequest` and
`FraudDecision` models documented in [contracts-v1.md](contracts-v1.md).
Invalid request bodies receive FastAPI's standard `422` validation response.
Application correlation failures return `500` with a generic error body; the
underlying exception details are not exposed in the response. Other assessor
errors are allowed to propagate through the framework's normal server-error
handling.

The response is a decision recommendation only. This endpoint does not hold,
block, release, or otherwise alter a payment.
The optional local Ollama advisory is wired only into the synthetic demo; it
does not alter this API's deterministic analysis response.

## Composition and dependency injection

Applications create the API with an already-wired
`TransactionAnalysisPipeline` and `ApiKeySettings`. This keeps rule, scoring,
policy, and secret-source choices outside the HTTP adapter and avoids
imposing application-specific defaults. The deployment composition root
supplies validated rule, scoring, and policy configuration per tenant:

```python
import os

from pydantic import SecretStr

from fraud_detection.api import ApiKeySettings, TenantApiKey, create_app
from fraud_detection.application import (
    AssessmentComponents,
    RuleBasedTransactionAssessor,
    TransactionAnalysisPipeline,
)

# Construct each component set from validated tenant configuration. The
# credential is injected by the runtime; do not hardcode it or log it.
tenant_a = AssessmentComponents(
    rule_engine=rule_engine,
    risk_scorer=risk_scorer,
    policy=policy,
)
pipeline = TransactionAnalysisPipeline(
    RuleBasedTransactionAssessor(
        rule_engine,
        risk_scorer,
        policy,
        tenant_components={"tenant-a": tenant_a},
    )
)
api_key_settings = ApiKeySettings(
    tenant_api_keys=(
        TenantApiKey(
            api_key=SecretStr(os.environ["FRAUD_AGENT_TENANT_A_API_KEY"]),
            tenant_id="tenant-a",
            actor="tenant-a-service",
        ),
    ),
)
app = create_app(pipeline, api_key_settings)
```

FastAPI resolves the pipeline through `get_transaction_pipeline`, which can
also be overridden in tests or by an outer composition layer. Readiness
confirms that the pipeline and API-key configuration are present; it does not
check tenant-specific assessment mappings, databases, gateways, or other
external systems, none of which are part of this phase. Readiness is unavailable
unless at least one tenant-bound key or an explicitly enabled shared
single-tenant analysis key is configured.

## API-key boundary and limitations

Protected routes require `X-API-Key`. Missing or incorrect keys receive a
generic `401`. If API-key settings are absent at the composition boundary, the
protected route fails closed with `503`, and readiness is unavailable.
Readiness also returns `503` when only a shared key is configured without its
explicit single-tenant analysis opt-in, because that key cannot authorize
analysis. Keys must be at least 32 characters and are held in Pydantic
`SecretStr` settings;
comparisons use `secrets.compare_digest`. The liveness endpoint remains
public.

`TenantApiKey` credentials are bound to a tenant ID and stable actor ID at
startup and can access transaction analysis and case-management routes. The
analysis pipeline receives that identity and request/correlation metadata for
each call. A supplied request `tenant_id` is only an assertion: it must match
the credential-bound tenant or the request is rejected. The response carries
the authenticated tenant ID and correlation ID.

The shared `api_key` is not accepted for analysis by default. To preserve a
single-tenant development setup, explicitly set
`allow_shared_analysis=True` and `shared_analysis_tenant_id`; the key is then
bound to that one configured tenant and actor. In addition,
`RuleBasedTransactionAssessor` requires a `tenant_components` entry for every
tenant key. Missing tenant configuration fails closed with `503`. Reuse of
the default component set requires the explicit `allow_shared_components=True`
development option. A request-level context is passed as an immutable value;
it is never stored on shared assessor or rule objects.

Analysis is recommendation-only and has no state-changing side effect, so it
does not implement idempotency. Correlation and request IDs are optional
headers capped at 128 characters; correlation ID is echoed in the decision.
Use durable tenant-scoped idempotency for any future state-changing workflow.
The actor is a configured service identity, not proof of an individual human
analyst.

This remains a minimal authentication foundation, not a complete security
system. Keys are static application configuration: the API does not issue,
persist, rotate, or revoke them, and it has no roles, OAuth2/JWT, rate
limiting, IP allowlists, or durable audit store. Tenant component mappings
are static application configuration, not a dynamic tenant registry. Supply
keys through a deployment secret mechanism, use TLS, and provide operational
rotation and request controls at the deployment boundary. This is not a
compliance or production-readiness claim. See
[fraud-cases.md](fraud-cases.md) for lifecycle and persistence limitations.
