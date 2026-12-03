# Local synthetic payment demo

The demo is a small local web application for exercising the existing fraud
analysis pipeline, tenant-scoped case service, mock notification provider, and
mock payment gateway together. The page is a synthetic payment form, not a
scenario picker: users enter a bounded amount and synthetic references, select
a mock payment method and demo region, and optionally set generated device or
network risk signals. The server maps those safe fields to the existing
transaction contract and generates all payment, transaction, device, and
network identifiers. It never accepts card numbers, CVVs, real customer data,
arbitrary IP addresses, or external provider credentials.

## Run with Docker

The demo container is the complete application runtime. The host needs Docker
Engine or Docker Desktop with Compose v2 and a browser; Python does not need to
be installed on the host. The first build downloads the Python base image and
the package dependencies.

```shell
docker compose up --build
```

Open [http://127.0.0.1:8000/demo](http://127.0.0.1:8000/demo). The published
port is bound to host loopback only. Compose runs readiness and liveness
healthchecks, and the app runs as a non-root user with a read-only container
filesystem. A named Docker volume stores its SQLite database and event file.

In another terminal, run the in-container smoke check:

```shell
docker compose exec -T fraud-demo python /app/scripts/docker_smoke.py
```

To stop and remove the app container and its network while retaining demo
records:

```shell
docker compose down
```

To also permanently erase the demo's named volume and all its local records:

```shell
docker compose down -v
```

The CLI prints a fresh API key for `/api/v1/fraud/analyze` to the container
logs. It is generated per container start, bound to the `local-demo` tenant,
and should not be shared. The browser demo does not receive or store the key.
Use `docker compose logs fraud-demo` to view the logs.

Compose defaults to the private subnet `172.29.0.0/24` for the demo container
and only trusts clients from that configured Docker network or loopback. If
the subnet conflicts with another local network, change
`FRAUD_DEMO_DOCKER_SUBNET` in `.env` (copy `.env.example` first); Compose uses
the same value both for network allocation and trusted-client validation.

The Compose file does not create, stop, or reconfigure Ollama. It connects to
the existing host Ollama service at
`http://host.docker.internal:11434`, using Docker's host-gateway mapping. The
adapter permits this exact host and port only when Compose enables the
host-gateway option. In Docker Compose, the page starts an LLM advisory
automatically after each synthetic payment submission, without waiting for it
before showing the deterministic outcome. Ollama inference is slow on the
currently observed CPU-only configuration; the page displays a pending state
and polls for the result. If Ollama is unavailable, overloaded, times out, or
returns invalid output, the advisory becomes `MANUAL_REVIEW`. Advice never
changes the mock payment outcome. The smoke check does not call Ollama.

## Run locally for Python development

Use Python 3.12 or newer:

```shell
python -m pip install -e ".[demo]"
python -m fraud_detection.demo
```

The server binds to `127.0.0.1:8000`. Open
[http://127.0.0.1:8000/demo](http://127.0.0.1:8000/demo). The console prints a
fresh API key for the normal `/api/v1/fraud/analyze` endpoint; it is generated
for that process, bound to the `local-demo` tenant, and should not be shared
or reused. The browser demo does not receive or store that key. Its
`/demo/run` endpoint is restricted to loopback clients and submits a fixed
scenario directly to the same application pipeline.

The CLI configures the local `qwen3:8b` advisory, but automatic inference is
disabled by default for direct Python runs. Set
`FRAUD_DEMO_AUTOMATIC_ADVISORY=1` to enable it. Docker Compose enables this
setting by default for the local demo. On each form submission, the page
immediately shows the deterministic decision and mock payment status while the
advisory runs in the background. It then displays the schema-validated
recommendation and model tag separately from the deterministic decision.
Automatic advisory work is bounded to one inference at a time; while busy,
subsequent submissions receive a `MANUAL_REVIEW` advisory fallback. The model
cannot change the mock gateway outcome; timeouts, unavailability, and invalid
responses also route the advisory to `MANUAL_REVIEW` and require human
confirmation. The programmatic `create_demo_app()` factory leaves automatic
advisory disabled unless explicitly enabled. See
[local-llm-advisory.md](local-llm-advisory.md) for configuration, safety
boundaries, smoke testing, and measured latency/memory.

In Docker Compose, `demo.sqlite3` and `events.jsonl` are stored in the
`fraud-demo-data` named volume mounted at `/var/lib/fraud-demo`. In local
Python development mode, the same files are stored in
`.payment-fraud-demo` under the working directory. SQLite is the source of
truth for synthetic payment status, region, gateway attempts/events, and the
local email outbox; the event file is an append-only projection. Each response
displays the current payment, attempts, events, projection state, and outbox
entry. If projection fails, the response shows a pending status and error
code; use **Retry pending event-file projection** after fixing the local file
problem. Event IDs are deduplicated during retries, so SQLite remains
authoritative and retries do not duplicate already-written events.

The email notification is recorded as `QUEUED` in SQLite for the reserved
`example.invalid` recipient; nothing is sent through SMTP or an external
service. In Docker mode, `docker compose down` preserves the volume;
`docker compose down -v` removes it. In local Python mode, stop the server and
remove its `.payment-fraud-demo` directory to reset records. Restarting without
removing the corresponding storage preserves prior payment/event/outbox
records and continues the synthetic transaction sequence.

## Use the synthetic payment form

Submit an invented amount from USD 0.01 to 100,000, choose one of the fixed
synthetic customer references, mock payment methods, and synthetic regions.
The optional new-device and VPN/proxy checkboxes create server-side test
signals; the latter uses a reserved documentation IP rather than the browser's
network address. Arbitrary customer text and extra fields are rejected.

For a simple allowed payment, keep the default amount and region with both
signals unchecked. To exercise stronger deterministic rules, use an amount
above the configured high-value threshold, select **Test region · XZ risk
signal**, and check both optional signals. The result area presents the
deterministic decision, score, matched reasons, mock payment status, synthetic
region, attempts, event history, case/alert, local email outbox, and event-file
projection status. The LLM recommendation appears separately when its
background job finishes. Expand **Inspect v1 transaction request JSON** to
view/copy the sanitized contract body and **Inspect minimized Ollama input
JSON** to view/copy the exact derived features supplied to the advisory. These
are separate from the deterministic rule IDs/results. **Inspect agent, policy,
and mock-action JSON** exposes the validated agent flag, deterministic
decision, and simulated payment outcome as distinct layers.
The form runs the v1
request object through the local pipeline directly; it does not make an
additional HTTP request to `/api/v1/fraud/analyze` or expose its API key. The
normal `/api/v1/fraud/analyze` endpoint remains deterministic.

The results include the decision, score, matched rules and reasons, mock
gateway operation outcomes and status, a synthetic region, persisted attempts
and events, and the local email-outbox notification. A non-allow decision also
includes the in-memory case, its initial audit event, and mock alert-delivery
outcome. The baseline does not create a case or alert. Cases and mock alerts
are process-local; payment rows, attempts, events, and the email outbox persist
in the demo-owned SQLite database. All IDs and context values are synthetic.

## Safety and limitations

- Every payment operation uses `MockPaymentGateway`; this demo has no network
  gateway adapter, Stripe/PayPal SDK, live endpoint, or provider credential.
- LLM output is untrusted advice only; deterministic policy controls the
  displayed mock payment status and no model recommendation authorizes an
  action.
- The Compose demo automatically requests advice after each submission. This
  advisory is optional for direct Python use, asynchronous, and limited to one
  concurrent inference. The current local model may take tens of seconds or
  longer; its response is not a payment authorization.
- Do not enter real card data, CVVs, personal data, or production transaction
  details. The UI offers only a bounded amount and fixed synthetic choices,
  with no arbitrary identity or payment-credential fields.
- Keep the server on loopback. The demo endpoints reject non-loopback clients;
  do not mount this application behind a public proxy or deploy it.
- The mock gateway, cases, alerts, and audit history are process-local and
  disappear when the server stops. SQLite payment/attempt/event/outbox rows
  persist only in the demo-owned directory. Outcomes are illustrative.
- The current rules inspect only supplied context and configured thresholds.
  Velocity analysis, linked-identity analysis, real geolocation, provider
  sandbox integrations, and production risk calibration are not implemented.
- This is a local testing aid, not a payment processor, compliance control, or
  production-ready fraud decision system.
