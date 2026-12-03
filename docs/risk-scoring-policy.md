# Risk scoring and decision policy

Rule findings, risk scoring, and policy are separate services. Rules report
matches; scoring assigns configured weights; policy maps the resulting score
to a decision and recommendation. None of these components executes payment
actions.

## Weighted score

`RiskScoringConfig` maps rule IDs to integer weights from 0 to 100. The
`WeightedRiskScorer` sums the weights for matched findings and caps the result
at 100. Every matched rule must have a configured weight; missing weights and
duplicate findings are errors instead of silent omissions or double
counting. No matches produce score 0.

Risk bands have separately configurable, strictly increasing upper bounds.
Defaults:

| Level | Score |
| --- | --- |
| LOW | 0–20 |
| MEDIUM | 21–40 |
| ELEVATED | 41–60 |
| HIGH | 61–80 |
| CRITICAL | 81–100 |

Example:

```json
{
  "schema_version": 1,
  "rule_weights": {
    "R002": 25,
    "R006": 30,
    "R016": 20
  },
  "low_max": 20,
  "medium_max": 40,
  "elevated_max": 60,
  "high_max": 80
}
```

## Default weights

`fraud_detection/defaults.py` ships these weights for the reference rule set:

| Rule | Points |
| --- | --- |
| R002 High amount | 25 |
| R006 New device, high value | 30 |
| R014 High-risk country | 35 |
| R016 VPN or proxy | 20 |
| R020 Rapid attempts | 45 |
| R021 Unusual amount | 35 |
| R022 Country mismatch | 25 |

Weights are different on purpose: a VPN alone is weak evidence, rapid repeated
attempts are strong. They are starting points to tune on real data.

## Policy decisions

`PolicyEngine` uses a distinct `PolicyConfig` with defaults `allow_max=39`,
`review_max=60`, and `hold_max=80`; remaining scores map to BLOCK. All
thresholds are validated and configurable. The service returns a policy
decision with a recommendation: ALLOW, MANUAL_REVIEW, HOLD_PAYMENT, or
BLOCK_PAYMENT. A recommendation is not an action command and no gateway or
host application is called. RELEASE remains an explicitly authorized
external workflow, not a risk-score outcome.

`RuleBasedTransactionAssessor` composes the rule engine, `RiskScorer` port,
and `DecisionPolicy` port and maps the result to the v1 `FraudDecision`
contract. Each service can be replaced independently. The current default
composition is synchronous and in-process; persistence, async workers,
tenant-specific config loading, and action authorization are future work.
