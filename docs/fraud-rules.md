# Configurable fraud rules

The rule engine evaluates a `Transaction` and its validated v1
`TransactionContext` using injected, deterministic rules. It has no database,
gateway, API, or host-application dependencies. `RuleSet` is a validated,
versioned JSON configuration model; unknown fields, invalid values, and
duplicate rule identifiers are rejected.

## Initial rule set

| ID | Rule | Configuration and inputs |
| --- | --- | --- |
| R002 | Abnormally high transaction amount | Per-currency `thresholds_minor`; matches at or above the configured threshold. |
| R006 | New device with high-value transaction | Per-currency `thresholds_minor`; requires `device.is_new` and threshold match. |
| R014 | High-risk country | Configured ISO-style two-letter country codes; checks location and IP country context. |
| R016 | VPN or proxy IP | Configurable VPN/proxy flags; uses only the supplied IP context signals. |

Example:

```json
{
  "schema_version": 1,
  "rules": [
    {
      "rule_id": "R002",
      "enabled": true,
      "severity": "HIGH",
      "version": 1,
      "thresholds_minor": {
        "INR": 7500000,
        "USD": 100000
      }
    }
  ]
}
```

Amount thresholds are currency-specific minor units; if an enabled amount
rule has no threshold for a transaction currency, evaluation raises
`MissingCurrencyThresholdError` rather than silently skipping the rule.
Rules snapshot validated configuration when the engine is built; rebuild the
engine to apply configuration changes.
Country and IP rules rely on supplied context, not external reputation or
geolocation services. Disabled rules are skipped. Rule matches carry an ID,
name, severity, version, and explanation, but do not assign weights, scores,
or payment actions. Configure score weights separately in
`RiskScoringConfig`; severity is descriptive and is not converted into a
weight.

Velocity rules are intentionally not included: the current context contract
does not provide time-bounded transaction history. They can be added when a
history abstraction supplies a well-defined window. Scoring and decision
policy remain separate from rule evaluation.
