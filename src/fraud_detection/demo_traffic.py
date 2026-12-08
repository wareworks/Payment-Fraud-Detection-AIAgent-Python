"""Synthetic customers, reference IP data and a production-like traffic generator.

Everything here is invented. IP addresses come from the reserved documentation
ranges (RFC 5737), so none of them identifies a real network. The traffic
generator knows which payments are fraudulent, but only so the demo can score
the agent afterwards: the agent itself receives raw facts and no labels.
"""

import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from ipaddress import ip_network

from fraud_detection.adapters.outbound.history import SqliteTransactionHistory
from fraud_detection.adapters.outbound.ipintel import (
    StaticIpIntelligence,
    StaticIpNetwork,
)
from fraud_detection.ports.outbound import HistoryRecord, IpIntelligence

DEMO_IP_INTELLIGENCE = StaticIpIntelligence(
    [
        StaticIpNetwork(ip_network("198.51.100.0/24"), IpIntelligence("US")),
        StaticIpNetwork(ip_network("203.0.113.0/24"), IpIntelligence("GB")),
        StaticIpNetwork(ip_network("192.0.2.0/24"), IpIntelligence("XZ")),
        StaticIpNetwork(
            ip_network("192.0.2.128/26"), IpIntelligence("US", is_vpn=True)
        ),
        StaticIpNetwork(
            ip_network("192.0.2.192/26"), IpIntelligence("DE", is_proxy=True)
        ),
    ]
)


class DemoSourceIp(StrEnum):
    """Addresses a host application could observe. The agent works out the rest."""

    HOME_US = "198.51.100.20"
    UK = "203.0.113.9"
    HIGH_RISK_COUNTRY = "192.0.2.50"
    COMMERCIAL_VPN = "192.0.2.140"
    OPEN_PROXY = "192.0.2.200"


FORM_CUSTOMERS = ("demo-customer-001", "demo-customer-002", "synthetic-customer-003")
NORMAL_CUSTOMER_COUNT = 70
ATTACK_CUSTOMER_COUNT = 10
_SEED_DAYS = (2, 5, 9, 14, 21, 30)
_SEED_BASE_AMOUNTS = (4_500, 6_000, 8_000, 9_500, 7_000, 11_000)


def simulated_customer(index: int) -> str:
    return f"sim-customer-{index:03d}"


def laptop_id(customer_id: str) -> str:
    return f"{customer_id}-laptop"


def phone_id(customer_id: str) -> str:
    return f"{customer_id}-phone"


def seed_customer(
    history: SqliteTransactionHistory,
    tenant_id: str,
    customer_id: str,
    now: datetime | None = None,
) -> None:
    """Give a new demo customer six approved past payments (about $77 on average)."""
    if history.has_history(tenant_id, customer_id):
        return
    moment = now or datetime.now(UTC)
    for index, (days, amount) in enumerate(
        zip(_SEED_DAYS, _SEED_BASE_AMOUNTS, strict=True)
    ):
        history.record(
            tenant_id,
            customer_id,
            HistoryRecord(
                transaction_id=f"seed-{customer_id}-{index}",
                occurred_at=moment - timedelta(days=days),
                amount_minor=amount,
                currency="USD",
                decision="ALLOW",
                device_id=laptop_id(customer_id) if index % 2 == 0 else phone_id(
                    customer_id
                ),
                ip_country="US",
                billing_country="US",
            ),
        )


class TrafficLabel(StrEnum):
    NORMAL = "normal"
    CARD_TESTING = "card_testing"
    ACCOUNT_TAKEOVER = "account_takeover"
    LARGE_PURCHASE = "large_purchase"
    FOREIGN_IP = "foreign_ip"


LABEL_TEXT = {
    TrafficLabel.NORMAL: "Normal customer purchase",
    TrafficLabel.CARD_TESTING: "Card testing: rapid tiny payments",
    TrafficLabel.ACCOUNT_TAKEOVER: "Account takeover: new device, foreign IP",
    TrafficLabel.LARGE_PURCHASE: "Unusually large purchase",
    TrafficLabel.FOREIGN_IP: "Payment from a high-risk country",
}


@dataclass(frozen=True, slots=True)
class RawPayment:
    """Only what a host application would observe about a payment."""

    customer_id: str
    amount_minor: int
    currency: str
    payment_method: str
    device_id: str
    source_ip: str
    billing_country: str
    label: TrafficLabel = TrafficLabel.NORMAL
    group: int = 0


def generate_traffic(rng: random.Random, count: int) -> list[RawPayment]:
    """Build a shuffled mix of normal payments and four fraud patterns."""
    count = max(8, count)
    # Attacks use their own customer pool, so a victim's burst of attempts in one
    # run cannot make that customer look suspicious as a normal buyer in the next.
    attack_customers = iter(
        simulated_customer(NORMAL_CUSTOMER_COUNT + number)
        for number in rng.sample(range(1, ATTACK_CUSTOMER_COUNT + 1), 4)
    )
    groups: list[list[RawPayment]] = []

    victim = next(attack_customers)
    bot_device = f"bot-device-{rng.randrange(10_000):04d}"
    groups.append(
        [
            RawPayment(
                victim,
                rng.choice((100, 150, 200, 300)),
                "USD",
                "mock_card",
                bot_device,
                DemoSourceIp.COMMERCIAL_VPN.value,
                "US",
                TrafficLabel.CARD_TESTING,
                1,
            )
            for _ in range(6)
        ]
    )
    victim = next(attack_customers)
    groups.append(
        [
            RawPayment(
                victim,
                rng.randrange(90_000, 240_000, 100),
                "USD",
                "mock_card",
                f"unseen-device-{rng.randrange(10_000):04d}",
                DemoSourceIp.UK.value,
                "US",
                TrafficLabel.ACCOUNT_TAKEOVER,
                2,
            )
        ]
    )
    victim = next(attack_customers)
    groups.append(
        [
            RawPayment(
                victim,
                rng.randrange(550_000, 900_000, 100),
                "USD",
                "mock_card",
                laptop_id(victim),
                DemoSourceIp.HOME_US.value,
                "US",
                TrafficLabel.LARGE_PURCHASE,
                3,
            )
        ]
    )
    victim = next(attack_customers)
    groups.append(
        [
            RawPayment(
                victim,
                rng.randrange(8_000, 20_000, 100),
                "USD",
                "mock_bank_transfer",
                laptop_id(victim),
                DemoSourceIp.HIGH_RISK_COUNTRY.value,
                "US",
                TrafficLabel.FOREIGN_IP,
                4,
            )
        ]
    )

    attack_total = sum(len(group) for group in groups)
    normal_total = max(0, count - attack_total)
    normal_customers = [
        simulated_customer(number)
        for number in rng.sample(
            range(1, NORMAL_CUSTOMER_COUNT + 1),
            min(normal_total, NORMAL_CUSTOMER_COUNT),
        )
    ]
    normal: list[RawPayment] = []
    for index in range(normal_total):
        customer = normal_customers[index % len(normal_customers)]
        device = laptop_id(customer) if rng.random() < 0.6 else phone_id(customer)
        normal.append(
            RawPayment(
                customer,
                rng.randrange(2_000, 15_000, 50),
                "USD",
                rng.choice(("mock_card", "mock_bank_transfer")),
                device,
                DemoSourceIp.HOME_US.value,
                "US",
                TrafficLabel.NORMAL,
                0,
            )
        )

    # Keep each pattern's own attempts in order while mixing the groups together.
    queues: list[list[RawPayment]] = [list(group) for group in groups]
    queues.extend([item] for item in normal)
    ordered: list[RawPayment] = []
    while queues:
        queue = rng.choice(queues)
        ordered.append(queue.pop(0))
        if not queue:
            queues.remove(queue)
    return ordered
