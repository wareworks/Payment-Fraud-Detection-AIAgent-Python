# How the agent detects fraud on its own

A host application sends **raw facts only**. The agent derives every risk signal
itself, scores the payment, and returns a decision with reasons. Nobody has to
tick a "VPN" box or mark a device as new.

## What the host sends

| Field | Example |
| --- | --- |
| `customer_id` | `cust-1` |
| `amount_minor`, `currency` | `180000`, `USD` |
| `context.device.device_id` | the device or browser id the host observed |
| `context.ip.ip_address` | the client IP address |
| `context.location.country_code` | the billing country |
| `timestamp`, `transaction_id`, `context.payment` | as in the v1 contract |

Any value a caller supplies for a field the agent computes (`device.is_new`,
`ip.country_code`, `ip.is_vpn`, `ip.is_proxy`, `customer.previous_transaction_count`)
is overwritten. A caller cannot hide a risky device or VPN by claiming otherwise.

## What the agent works out

`SignalEnricher` (`fraud_detection.detection`) runs before the rules:

| Derived signal | How it is computed |
| --- | --- |
| Device is new | The device id is not in any **approved** past payment of this customer. |
| IP country, VPN, proxy | `IpIntelligencePort.lookup(ip)`. The demo uses a static table; production would use a geolocation database and an anonymizer feed. |
| Attempts in the last 10 minutes | Past attempts by this customer in the window, plus the current one. |
| Usual amount | Average of this customer's approved payments in the same currency, and the ratio of this payment to it. |
| Billing country vs IP country | Compared directly. |

The result is stored in `context.metadata["derived_signals"]` and is returned to the
caller in the decision's reasons.

Only **approved** payments build trust. A blocked or held payment never makes its
device, country or amount look normal later, so an attacker cannot teach the agent.
Every analyzed attempt, approved or not, is recorded so velocity can be counted.

## Rules, points and decisions

| Rule | Fires when | Points |
| --- | --- | --- |
| R002 High amount | Amount at or above the per-currency limit (USD 5,000). | 25 |
| R006 New device, high value | Device is new and amount is USD 1,000 or more. | 30 |
| R014 High-risk country | IP country is in the high-risk list (demo: `XZ`). | 35 |
| R016 VPN or proxy | IP is in a VPN or proxy network. | 20 |
| R020 Rapid attempts | More than 4 attempts by one customer in 10 minutes. | 45 |
| R021 Unusual amount | At least 5x the customer's own average, USD 500 or more, with 3+ approved payments. | 35 |
| R022 Country mismatch | IP country differs from billing country. | 25 |

Points add up (capped at 100). The policy maps the total:

| Score | Decision | Mock payment |
| --- | --- | --- |
| 0 to 39 | ALLOW | captured |
| 40 to 60 | REVIEW | held |
| 61 to 80 | HOLD | held |
| 81 to 100 | BLOCK | blocked |

Weights, thresholds and bands live in `fraud_detection/defaults.py` and are meant to
be tuned for a real business. A VPN alone (20 points) is allowed; a VPN plus a
mismatched country (45) is reviewed.

## Worked examples

| Payment | Derived by the agent | Score | Decision |
| --- | --- | --- | --- |
| USD 85, usual laptop, home IP | nothing unusual | 0 | ALLOW |
| USD 7,500, usual laptop, home IP | amount over limit, 96x the customer's usual | 60 | REVIEW |
| USD 1,800, never-seen device, IP in GB, billing US | new device, 23x usual, country mismatch | 90 | BLOCK |
| USD 120, usual laptop, IP in `XZ`, billing US | high-risk country, country mismatch | 60 | REVIEW |
| Six USD 1 to 3 payments in a minute, new device, VPN | VPN, then rapid attempts from the 5th attempt | 65 | HOLD |

## Using it in an application

```python
from fraud_detection.adapters.outbound.history import SqliteTransactionHistory
from fraud_detection.defaults import build_default_pipeline

history = SqliteTransactionHistory(Path("fraud-history.sqlite3"))
pipeline = build_default_pipeline(
    history=history,
    ip_intelligence=my_geoip_adapter,   # implements IpIntelligencePort
    tenant_id="my-shop",
)
decision = pipeline.analyze(request, analysis_context=ctx)
```

The HTTP endpoint `POST /api/v1/fraud/analyze` calls the same pipeline, so a host can
simply POST the raw request. To go to production you provide:

1. An `IpIntelligencePort` backed by real geolocation and VPN/proxy data.
2. A durable shared `TransactionHistoryPort` (the SQLite adapter is single-node;
   PostgreSQL or similar is needed for several app servers).
3. Tuned thresholds and weights, validated on your own labelled history.
4. Your own payment-action authorization (the demo uses a mock gateway only).

## Limits

- Rules and weights are hand-set, not learned. Nothing here is calibrated on real
  fraud data.
- History is per customer. There is no cross-customer linking (shared devices or
  cards), no impossible-travel check, and no learning from case outcomes yet.
- The first payments of a brand-new customer have no history, so the amount rule
  stays silent and every device counts as new.
- The IP table in the demo is invented documentation address space.
