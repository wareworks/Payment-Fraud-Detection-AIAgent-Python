# Review guide

A 10-minute walkthrough for someone testing the prototype for the first time.

## What it is

A fraud detection agent for card and bank payments. A host application sends raw
facts about a payment (customer, amount, device, IP address, billing country). The
agent works out the risk signals itself from the customer's history and the network it
sees, scores the payment from 0 to 100 and answers ALLOW, REVIEW, HOLD or BLOCK, with
the reasons. A local LLM (Qwen3:8b through Ollama) adds a separate opinion that cannot
change the outcome.

Everything in the demo is synthetic. There is no real payment gateway, card data or
customer data.

## Set up

1. Start Docker Desktop. The LLM advisory needs an Ollama container with the model:
   `docker exec ollama ollama pull qwen3:8b`. Without it the demo still works and the
   advisory falls back to manual review.
2. Run `docker compose up --build` in the repository folder.
3. Open http://127.0.0.1:8000/demo.

## Test 1: single payments (about 3 minutes)

Click each example button and read the **Score breakdown** and **What the agent worked
out by itself**.

| Example | Expected |
| --- | --- |
| Normal purchase | ALLOW, score 0, payment captured |
| Unusually large | REVIEW, 60 (over the limit and about 96x the customer's usual amount) |
| Account takeover | BLOCK, 90 (new device, 23x usual, IP country differs from billing) |
| High-risk country | REVIEW, 60 |
| Proxy IP | REVIEW, 45 |

Check that: the reasons contain real numbers, the total equals the sum of points, the
case, alert and email outbox appear for anything other than ALLOW, and the request JSON
contains no risk flags (the agent derived them).

## Test 2: the agent finds fraud on its own (about 3 minutes)

In **Production traffic simulator** choose 20 payments and click **Run simulation**.
Normal purchases are mixed with four fraud patterns. Nothing in the payments says which
are fraud. Expected summary:

- Fraud patterns caught: 4 of 4.
- Normal wrongly flagged: 0.
- Card testing shows ALLOW for the first attempts, then HOLD once the customer exceeds
  4 attempts in 10 minutes.

Run it two or three times. Results are random each time but should stay at 4 of 4 and
0 false alarms.

## Test 3: it cannot be tricked

These are covered by the automated tests (`pytest`, 211 tests):

- A caller that claims `is_new: false` or `is_vpn: false` is overwritten by the agent's
  own finding.
- A blocked payment does not make its device, country or amount trusted later.
- The demo form rejects any extra field, such as a claimed risk signal (422).

## Test 4: LLM advisory (optional)

Submit **Account takeover**. The advisory panel shows a spinner with elapsed seconds
(about 20 s when warm, up to 2 minutes cold) and then the model's suggestion. It never
changes the payment status shown above it. Stop the Ollama container and submit again:
the advisory shows manual review and the payment result is unchanged.

## Known limits to state

- Rules and weights are hand-set, not learned from real fraud data.
- The IP database is an invented table. Production needs a real geolocation and VPN feed.
- Only per-customer history is used. No cross-customer linking, no impossible-travel
  check, no learning from reviewed cases yet.
- A brand-new customer has no history, so the unusual-amount rule stays silent.
- History is in SQLite on one node. Several servers need a shared database.
- It is a prototype and not a compliance control or production fraud service.

More detail: [detection.md](detection.md), [local-demo.md](local-demo.md),
[local-llm-advisory.md](local-llm-advisory.md).
