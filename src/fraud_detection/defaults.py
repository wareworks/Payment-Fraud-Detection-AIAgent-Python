"""Reference configuration and a one-call composition of the detection agent.

``build_default_pipeline`` wires signal enrichment, rules, scoring and policy so a
host application only has to send raw transaction facts. Replace any piece (rule
thresholds, weights, history store, IP intelligence) for a real deployment.
"""

from fraud_detection.application import (
    AssessmentComponents,
    RuleBasedTransactionAssessor,
    TransactionAnalysisPipeline,
)
from fraud_detection.detection import EnrichmentConfig, SignalEnricher
from fraud_detection.policy import PolicyConfig, PolicyEngine
from fraud_detection.ports.outbound import IpIntelligencePort, TransactionHistoryPort
from fraud_detection.rules import RuleSet, build_rule_engine
from fraud_detection.scoring import RiskScoringConfig, WeightedRiskScorer

# Points each matched rule adds to the 0-100 risk score.
DEFAULT_RULE_WEIGHTS: dict[str, int] = {
    "R002": 25,
    "R006": 30,
    "R014": 35,
    "R016": 20,
    "R020": 45,
    "R021": 35,
    "R022": 25,
}

# Rule id -> (name, plain-language trigger). Shown in the demo and the docs.
RULE_CATALOG: dict[str, tuple[str, str]] = {
    "R002": (
        "High amount",
        "Amount is at or above the per-currency limit (USD 5,000).",
    ),
    "R006": (
        "New device, high value",
        "Device never used in an approved payment and amount is USD 1,000 or more.",
    ),
    "R014": ("High-risk country", "IP address resolves to a high-risk country (XZ)."),
    "R016": ("VPN or proxy", "IP address belongs to a known VPN or proxy network."),
    "R020": (
        "Rapid attempts",
        "More than 4 payment attempts by one customer in 10 minutes.",
    ),
    "R021": (
        "Unusual amount",
        "Amount is 5x or more the customer's own average (USD 500 minimum).",
    ),
    "R022": (
        "Country mismatch",
        "IP address country differs from the billing country.",
    ),
}

HIGH_RISK_COUNTRIES = ["XZ"]
VELOCITY_MAX_ATTEMPTS = 4


def default_rule_set() -> RuleSet:
    """Amount thresholds are in minor units (cents) per currency."""
    return RuleSet.model_validate(
        {
            "rules": [
                {
                    "rule_id": "R002",
                    "thresholds_minor": {
                        "USD": 500_000,
                        "EUR": 450_000,
                        "GBP": 400_000,
                        "INR": 40_000_000,
                    },
                },
                {
                    "rule_id": "R006",
                    "thresholds_minor": {
                        "USD": 100_000,
                        "EUR": 90_000,
                        "GBP": 80_000,
                        "INR": 8_000_000,
                    },
                },
                {"rule_id": "R014", "country_codes": HIGH_RISK_COUNTRIES},
                {"rule_id": "R016"},
                {"rule_id": "R020", "max_attempts": VELOCITY_MAX_ATTEMPTS},
                {
                    "rule_id": "R021",
                    "thresholds_minor": {
                        "USD": 50_000,
                        "EUR": 45_000,
                        "GBP": 40_000,
                        "INR": 4_000_000,
                    },
                    "min_history_count": 3,
                    "ratio_threshold": 5.0,
                },
                {"rule_id": "R022"},
            ]
        }
    )


def default_scoring_config() -> RiskScoringConfig:
    return RiskScoringConfig(rule_weights=dict(DEFAULT_RULE_WEIGHTS))


def build_default_pipeline(
    *,
    history: TransactionHistoryPort,
    ip_intelligence: IpIntelligencePort | None = None,
    tenant_id: str | None = None,
    enrichment: EnrichmentConfig | None = None,
) -> TransactionAnalysisPipeline:
    """Compose enrichment, rules, scoring and policy into one analysis pipeline.

    With ``tenant_id`` the configuration is bound to that tenant only; without it
    the single configuration is shared, which suits a single-tenant deployment.
    """
    components = AssessmentComponents(
        rule_engine=build_rule_engine(default_rule_set()),
        risk_scorer=WeightedRiskScorer(default_scoring_config()),
        policy=PolicyEngine(PolicyConfig()),
    )
    if tenant_id is None:
        assessor = RuleBasedTransactionAssessor(
            components.rule_engine,
            components.risk_scorer,
            components.policy,
            allow_shared_components=True,
        )
    else:
        assessor = RuleBasedTransactionAssessor(
            components.rule_engine,
            components.risk_scorer,
            components.policy,
            tenant_components={tenant_id: components},
        )
    return TransactionAnalysisPipeline(
        assessor,
        SignalEnricher(history, ip_intelligence, enrichment),
    )
