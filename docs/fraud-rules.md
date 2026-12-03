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
| R020 | Rapid repeated attempts | `max_attempts`; fires when the derived attempt count in the enricher's window exceeds it. |
| R021 | Amount far above customer's normal | Per-currency `thresholds_minor` floor, `ratio_threshold` (default 5.0), `min_history_count` (default 3). |
| R022 | IP country differs from billing country | Derived IP country and the billing country. |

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
R014 and R016 read the IP context. When the pipeline has a `SignalEnricher`, that
context is filled by the agent from an `IpIntelligencePort`, not by the caller. R020,
R021 and R022 need the enricher: they read the `derived_signals` it attaches and
never match without them. See [detection.md](detection.md). Disabled rules are skipped. Rule matches carry an ID,
name, severity, version, and explanation, but do not assign weights, scores,
or payment actions. Configure score weights separately in
`RiskScoringConfig`; severity is descriptive and is not converted into a
weight.

Velocity (R020) and amount-anomaly (R021) rules rely on the history window supplied
by `TransactionHistoryPort`. Scoring and decision policy remain separate from rule
evaluation.
