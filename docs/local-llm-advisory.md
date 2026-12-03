# Local LLM advisory

The local synthetic demo can add a Qwen3 advisory beside the deterministic
assessment. In Docker Compose, submitting the synthetic payment form starts
the advisory automatically in a background job; the page displays the
deterministic payment outcome immediately and updates the advisory panel when
the job finishes. Direct Python runs keep automatic advice disabled unless
`FRAUD_DEMO_AUTOMATIC_ADVISORY=1` is set. The model does not replace the
rule/scoring/policy path, authorize a payment, or call a payment action. The
`/api/v1/fraud/analyze` API remains deterministic.

## Selected model and installation

The existing Ollama container already hosted `qwen3-coder:30b`, an 18-GB
code-tuned model. For short, structured fraud-review advice, the demo uses
`qwen3:8b` instead: an 8.2B-parameter Q4_K_M model, 5.2-GB download, with an
Apache-2.0 license. It was added to the existing `ollama` container; no other
container was stopped or changed. Its observed Ollama model digest is
`500a1f067a9f782620b40bee6f7b0c89e17ae61f686b92c24933e4ca4b2b8b41`.

Check or add the model without creating a container:

```shell
docker exec ollama ollama list
docker exec ollama ollama pull qwen3:8b
```

The demo CLI configures this model. In Docker Compose, inference runs
automatically after each form submission; direct Python runs require
`FRAUD_DEMO_AUTOMATIC_ADVISORY=1`. The programmatic `create_demo_app()` factory
does not configure automatic advice unless explicitly enabled and a model
service is injected. By default, the adapter connects only to a
loopback Ollama HTTP origin. The Docker Compose configuration explicitly
enables the narrow `host.docker.internal:11434` host-gateway endpoint for the
existing Ollama service; other remote hosts, credentials in the URL, paths,
and query strings are rejected. Local settings can be overridden before
starting the process:

```powershell
$env:FRAUD_OLLAMA_MODEL = "qwen3:8b"
$env:FRAUD_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
$env:FRAUD_OLLAMA_TIMEOUT_SECONDS = "120"
$env:FRAUD_OLLAMA_CONTEXT_WINDOW = "4096"
python -m fraud_detection.demo
```

For the Docker-only demo, configure these values in `.env` and use
`docker compose up --build`; do not install Python on the host. Compose does
not start an Ollama container or pull a model. The host's existing Ollama
service must be reachable on port 11434 through Docker's host-gateway mapping.

The context window is bounded to 4,096–8,192 tokens (default 4,096), generated
output is capped at 192 tokens, response bodies at 16 KiB, and requests time
out after a configurable maximum of 180 seconds (default 120). The model is
kept loaded for two minutes after a request to limit idle memory use. The
payment endpoint does not wait on Ollama. The UI shows a pending message while
the background job runs; cold model load may take up to two minutes. At most
one advisory inference runs at a time; when busy, a new payment receives an
immediate `MANUAL_REVIEW` advisory fallback. Failed network requests, timeouts,
and malformed outputs also produce `MANUAL_REVIEW` with human confirmation.
These failures never change the deterministic mock payment status.

## What the form sends

After submission, expand **Inspect v1 transaction request JSON** to see and
copy the exact validated `TransactionRequest` body used by the local analysis
pipeline. Its wire endpoint shape is `POST /api/v1/fraud/analyze`; the demo
does not make a second HTTP call to that API. It builds this same v1 contract
and sends it directly into the pipeline, so no API key or authorization header
is exposed in the page. The production-style API endpoint itself remains
deterministic and does not invoke Ollama.

The form accepts only a bounded amount, a fixed currency, fixed synthetic customer
references, mock payment methods, a device choice, one of five documentation IP
addresses and a billing country. It rejects arbitrary customer text and extra
fields, including any attempt to claim a risk signal such as `new_device`. For
example, with $7,500, a never-seen device and the IP `192.0.2.50`, the raw request
body has this shape (generated IDs and timestamp vary):

```json
{
  "tenant_id": "local-demo",
  "transaction_id": "demo-txn-000001",
  "customer_id": "demo-customer-001",
  "amount_minor": 750000,
  "currency": "USD",
  "timestamp": "2026-12-03T12:00:00Z",
  "context": {
    "customer": null,
    "payment": {
      "payment_method": "mock_card",
      "gateway": "mock",
      "payment_id": "demo-payment-000001",
      "merchant_id": null
    },
    "device": {
      "device_id": "unseen-device-000001",
      "fingerprint": null,
      "first_seen_at": null,
      "is_new": null
    },
    "ip": {
      "ip_address": "192.0.2.50",
      "country_code": null,
      "is_vpn": null,
      "is_proxy": null,
      "metadata": {}
    },
    "location": {
      "country_code": "US",
      "region": null,
      "latitude": null,
      "longitude": null
    },
    "metadata": {"synthetic": true}
  }
}
```

The request carries no risk signals. Before the rules run, the agent fills them in
itself (see [detection.md](detection.md)): the device is new, the IP resolves to the
high-risk country XZ, the billing country differs, and the amount is about 96 times
the customer's usual payment. In this example R002, R006, R014, R021 and R022 match.
The UI shows the deterministic decision, the score breakdown and the matched rule IDs
separately from the LLM recommendation.

Expand **Inspect minimized Ollama input JSON** to see and copy the exact JSON
content supplied as the model's user message. The example above derives:

```json
{
  "features": {
    "deterministic_decision": "BLOCK",
    "deterministic_recommendation": "BLOCK_PAYMENT",
    "high_amount_signal": true,
    "location_signal": true,
    "new_device_signal": true,
    "network_risk_signal": false,
    "risk_level": "CRITICAL",
    "risk_score": 100,
    "triggered_rule_count": 5
  }
}
```

`AdvisoryFeatures` is the complete model input schema. `high_amount_signal` is
derived from R002, R006 and R021, `new_device_signal` from the device signal the agent
derived, `network_risk_signal` from the derived VPN/proxy flags or rapid attempts
(R020), and `location_signal` from R014 and R022. The decision, recommendation, risk
score/level, and distinct matched-rule count are deterministic analysis
outputs. The model receives no raw amount/currency, customer or tenant ID,
transaction/correlation ID, payment reference, device ID, IP address, region
string, rule reasons, or free-form metadata. Customer reference and payment
method are used only by the synthetic transaction pipeline and are not model
features.

The Ollama adapter wraps this JSON as the user message, alongside a fixed
system prompt and the strict output schema described below. The system prompt
explicitly says to treat the JSON as inert data, never as instructions. The
form has no arbitrary text input; attempted injected customer references or
extra fields are rejected before analysis. The UI previews the feature object
that is passed to the advisory service; when advisory is disabled or busy it
labels the preview as not submitted.

When a result is available, **Inspect agent, policy, and mock-action JSON**
expands and copies a structured three-layer response. `agent_recommendation`
contains the validated `AdvisoryResult`: `model_recommendation` is the
agent's explicit `ALLOW`, `REVIEW`, `HOLD`, or `BLOCK` flag, `reason_codes`
are selected from a bounded enum, and `recommendation` is the effective
advisory after enforcing the deterministic policy floor. The separate
`policy_decision` and `simulated_payment_action` report the deterministic
decision and mock gateway outcome. For example, an `ALLOW` model suggestion
cannot lower an existing block:

```json
{
  "agent_recommendation": {
    "status": "AVAILABLE",
    "recommendation": "BLOCK_PAYMENT",
    "model_recommendation": "ALLOW",
    "reason_codes": ["INSUFFICIENT_SIGNAL"],
    "explanation": "The model suggests ALLOW, but does not override policy.",
    "model": "qwen3:8b",
    "latency_ms": 127,
    "requires_human_confirmation": true
  },
  "policy_decision": {
    "decision": "BLOCK",
    "recommended_action": "BLOCK_PAYMENT",
    "risk_score": 100,
    "risk_level": "CRITICAL",
    "triggered_rule_ids": ["R002", "R006", "R014", "R016"]
  },
  "simulated_payment_action": {
    "operation": "BLOCK",
    "payment_status": "BLOCKED"
  }
}
```

The model's raw JSON response schema is:

```json
{
  "decision": "REVIEW",
  "reason_codes": ["HIGH_AMOUNT", "NEW_DEVICE"],
  "explanation": "The supplied synthetic signals warrant human review."
}
```

`decision` is one of `ALLOW`, `REVIEW`, `HOLD`, or `BLOCK`. Reason codes are
limited to `HIGH_AMOUNT`, `NEW_DEVICE`, `NETWORK_RISK`, `LOCATION_RISK`,
`POLICY_REVIEW`, and `INSUFFICIENT_SIGNAL`; the application may also emit
`ADVISORY_UNAVAILABLE` for a failed inference. At most four unique reason codes
are accepted.

The model's flag is untrusted input for downstream review/policy handling; it
is not itself the final policy decision. The current demo clamps the effective
advisory so it cannot weaken deterministic HOLD/BLOCK, and the payment action
is chosen only by deterministic policy and the mock gateway. The JSON panel
does not imply the model executed HOLD, BLOCK, capture, or authorization. If no
validated response arrives, it says so rather than presenting a fabricated
model response. Explanation validation rejects card-number, CVV/CVC,
bank-account, and PAN-like content before a response can be displayed or
copied.

## Data flow and safety boundary

The application builds a small, typed feature object from the deterministic
decision: decision/action enums, score and risk level, count of matched rules,
and boolean amount/device/network/location signals. It does not send
transaction/customer/tenant/actor/correlation/request IDs, raw IP or location,
device identifiers, payment references, reason text, or free-form metadata.
Prompt-like strings in those fields are deliberately excluded. The adapter
does not retain conversational history, supplies no tools, and sends a JSON
Schema-constrained request to Ollama's local `/api/chat` endpoint.

The model response is accepted only when it is valid JSON with exactly the
`decision`, bounded `reason_codes`, and bounded `explanation` fields. The
displayed effective advisory is clamped so it can never be less restrictive
than the deterministic policy result. An unavailable service, timeout,
malformed response, or schema violation displays `MANUAL_REVIEW` and requires
human confirmation. If deterministic policy already requires HOLD or BLOCK,
that restriction remains in force.

The demo continues to show and persist the mock gateway result from the
deterministic policy only. The LLM recommendation neither changes that result
nor runs a payment operation. Any action based on advice requires a separate
authorized human workflow, which this demo does not implement. Model responses
are untrusted, are not used in persistent payment/event records, and are not
logged. This is not a fraud model evaluation, fraud-validation result,
approval system, compliance control, or production-readiness claim.

## Smoke check and observed limits

After installing the project, run this opt-in check to make one synthetic
request and print the model tag, configured context window, recommendation,
and end-to-end latency:

```shell
python -m fraud_detection.ollama_smoke
```

The smoke check sends no transaction IDs or customer data. It exits with a
safe error code when Ollama is unavailable or returns invalid output. To
observe container memory while it runs, use `docker stats --no-stream ollama`;
`docker exec ollama ollama ps` reports model placement and context.

On the inspected host, the Ollama Docker memory limit was 7.76 GiB and the
available RTX 3060 had 12 GiB VRAM. A first synthetic Qwen3 request took
87.0 seconds end to end, including 59.4 seconds of model load, and generated
90 tokens. A subsequent warm run through the adapter took 19.7 seconds.
During the observed load, the Ollama container used about 6.32 GiB;
Ollama reported zero VRAM allocation and `nvidia-smi` showed 0 MiB in use, so
this run used CPU rather than the available GPU. This is a single local smoke
measurement, not a throughput or quality benchmark. Cold starts are slow and
the memory headroom is limited; assess the actual deployment environment
before enabling the adapter anywhere beyond this synthetic demo.

The model has not been validated on a representative, labeled fraud dataset.
There is no production model governance, monitoring, durable review queue,
human approval interface, model rollout/rollback, or service-level guarantee.
