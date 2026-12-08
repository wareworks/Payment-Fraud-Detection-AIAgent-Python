from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest

from fraud_detection.adapters.outbound.history import (
    InMemoryTransactionHistory,
    SqliteTransactionHistory,
)
from fraud_detection.adapters.outbound.ipintel import (
    StaticIpIntelligence,
    StaticIpNetwork,
)
from fraud_detection.application import (
    AnalysisContext,
    AnalysisOutcome,
    TransactionAnalysisPipeline,
)
from fraud_detection.contracts.v1 import (
    DecisionType,
    DeviceContext,
    IpContext,
    LocationContext,
    PaymentContext,
    TransactionContext,
    TransactionRequest,
)
from fraud_detection.defaults import build_default_pipeline
from fraud_detection.detection import signals_from_context
from fraud_detection.ports.outbound import (
    HistoryRecord,
    IpIntelligence,
    TransactionHistoryPort,
)

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
TENANT = "tenant-a"
HOME_IP = "198.51.100.20"
VPN_IP = "192.0.2.140"
UK_IP = "203.0.113.9"
XZ_IP = "192.0.2.50"

IP_TABLE = StaticIpIntelligence(
    [
        StaticIpNetwork(ip_network("198.51.100.0/24"), IpIntelligence("US")),
        StaticIpNetwork(ip_network("203.0.113.0/24"), IpIntelligence("GB")),
        StaticIpNetwork(ip_network("192.0.2.0/24"), IpIntelligence("XZ")),
        StaticIpNetwork(
            ip_network("192.0.2.128/26"),
            IpIntelligence("US", is_vpn=True),
        ),
    ]
)


def seeded_history(history: TransactionHistoryPort) -> None:
    for index in range(6):
        history.record(
            TENANT,
            "cust-1",
            HistoryRecord(
                transaction_id=f"seed-{index}",
                occurred_at=NOW - timedelta(days=index + 2),
                amount_minor=8_000,
                currency="USD",
                decision="ALLOW",
                device_id="laptop-1",
                ip_country="US",
                billing_country="US",
            ),
        )


def request(
    transaction_id: str,
    *,
    amount_minor: int = 8_000,
    device_id: str = "laptop-1",
    ip: str = HOME_IP,
    billing: str = "US",
    at: datetime = NOW,
    claimed_new_device: bool | None = None,
    claimed_vpn: bool | None = None,
) -> TransactionRequest:
    return TransactionRequest(
        transaction_id=transaction_id,
        customer_id="cust-1",
        amount_minor=amount_minor,
        currency="USD",
        timestamp=at,
        context=TransactionContext(
            payment=PaymentContext(payment_method="card"),
            device=DeviceContext(device_id=device_id, is_new=claimed_new_device),
            ip=IpContext(ip_address=ip_address(ip), is_vpn=claimed_vpn),
            location=LocationContext(country_code=billing),
        ),
    )


def analyze(
    pipeline: TransactionAnalysisPipeline, tx: TransactionRequest
) -> AnalysisOutcome:
    return pipeline.analyze_detailed(
        tx,
        analysis_context=AnalysisContext(tenant_id=TENANT, actor="test"),
    )


@pytest.fixture(params=["memory", "sqlite"])
def pipeline(
    request: pytest.FixtureRequest, tmp_path: Path
) -> TransactionAnalysisPipeline:
    history: TransactionHistoryPort = (
        InMemoryTransactionHistory()
        if request.param == "memory"
        else SqliteTransactionHistory(tmp_path / "history.sqlite3")
    )
    seeded_history(history)
    return build_default_pipeline(
        history=history, ip_intelligence=IP_TABLE, tenant_id=TENANT
    )


def test_normal_payment_is_allowed_with_no_rules(
    pipeline: TransactionAnalysisPipeline,
) -> None:
    outcome = analyze(pipeline, request("t1"))

    assert outcome.decision.decision is DecisionType.ALLOW
    assert outcome.decision.risk_assessment.triggered_rule_ids == []
    signals = signals_from_context(outcome.request.context)
    assert signals is not None
    assert signals.device_is_new is False
    assert signals.ip_country == "US"


def test_agent_detects_new_device_vpn_and_geo_without_being_told(
    pipeline: TransactionAnalysisPipeline,
) -> None:
    outcome = analyze(
        pipeline,
        request("t2", amount_minor=180_000, device_id="stolen-phone", ip=UK_IP),
    )

    assert outcome.decision.decision is DecisionType.BLOCK
    assert set(outcome.decision.risk_assessment.triggered_rule_ids) == {
        "R006",
        "R021",
        "R022",
    }
    context = outcome.request.context
    assert context.device is not None and context.device.is_new is True
    assert context.ip is not None and context.ip.country_code == "GB"


def test_caller_claims_cannot_hide_a_new_device_or_vpn(
    pipeline: TransactionAnalysisPipeline,
) -> None:
    outcome = analyze(
        pipeline,
        request(
            "t3",
            amount_minor=150_000,
            device_id="unknown-device",
            ip=VPN_IP,
            claimed_new_device=False,
            claimed_vpn=False,
        ),
    )

    context = outcome.request.context
    assert context.device is not None and context.device.is_new is True
    assert context.ip is not None and context.ip.is_vpn is True
    assert "R006" in outcome.decision.risk_assessment.triggered_rule_ids
    assert "R016" in outcome.decision.risk_assessment.triggered_rule_ids


def test_rapid_attempts_trigger_velocity_rule(
    pipeline: TransactionAnalysisPipeline,
) -> None:
    decisions = [
        analyze(
            pipeline,
            request(
                f"burst-{index}",
                amount_minor=200,
                at=NOW + timedelta(seconds=index * 20),
            ),
        ).decision
        for index in range(6)
    ]

    flagged = ["R020" in d.risk_assessment.triggered_rule_ids for d in decisions]
    assert flagged == [False, False, False, False, True, True]
    assert decisions[-1].decision is DecisionType.REVIEW


def test_unusual_amount_is_flagged_against_customer_average(
    pipeline: TransactionAnalysisPipeline,
) -> None:
    outcome = analyze(pipeline, request("t4", amount_minor=65_000))

    assert outcome.decision.risk_assessment.triggered_rule_ids == ["R021"]
    assert "8.1x" in outcome.decision.risk_assessment.reasons[0]


def test_blocked_attempts_do_not_make_a_device_trusted(
    pipeline: TransactionAnalysisPipeline,
) -> None:
    first = analyze(
        pipeline,
        request("a1", amount_minor=180_000, device_id="thief", ip=UK_IP),
    )
    second = analyze(
        pipeline,
        request(
            "a2",
            amount_minor=180_000,
            device_id="thief",
            ip=UK_IP,
            at=NOW + timedelta(minutes=30),
        ),
    )

    assert first.decision.decision is DecisionType.BLOCK
    signals = signals_from_context(second.request.context)
    assert signals is not None and signals.device_is_new is True


def test_repeating_a_transaction_id_does_not_count_as_a_new_attempt(
    pipeline: TransactionAnalysisPipeline,
) -> None:
    analyze(pipeline, request("same", amount_minor=200))
    again = analyze(pipeline, request("same", amount_minor=200))

    signals = signals_from_context(again.request.context)
    assert signals is not None and signals.attempts_in_window == 1


def test_static_ip_intelligence_prefers_most_specific_network() -> None:
    found = IP_TABLE.lookup(ip_address(VPN_IP))
    assert found is not None and found.is_vpn is True
    other = IP_TABLE.lookup(ip_address(XZ_IP))
    assert other is not None and other.is_vpn is False and other.country_code == "XZ"
    assert IP_TABLE.lookup(ip_address("8.8.8.8")) is None
