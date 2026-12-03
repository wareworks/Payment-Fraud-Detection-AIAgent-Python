"""Ports the detection layer uses to learn from past activity and IP intelligence."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Protocol


@dataclass(frozen=True, slots=True)
class HistoryRecord:
    """One analyzed payment attempt, stored so later attempts can be compared."""

    transaction_id: str
    occurred_at: datetime
    amount_minor: int
    currency: str
    decision: str
    device_id: str | None = None
    ip_country: str | None = None
    billing_country: str | None = None


class TransactionHistoryPort(Protocol):
    """Per-tenant, per-customer history of analyzed attempts."""

    def recent(
        self,
        tenant_id: str,
        customer_id: str,
        *,
        since: datetime,
        limit: int,
    ) -> Sequence[HistoryRecord]:
        """Return attempts at or after ``since``, newest first, up to ``limit``."""
        ...

    def record(
        self,
        tenant_id: str,
        customer_id: str,
        record: HistoryRecord,
    ) -> None:
        """Store an attempt. Repeating a ``transaction_id`` must not duplicate it."""
        ...


@dataclass(frozen=True, slots=True)
class IpIntelligence:
    """What an IP reputation or geolocation source knows about an address."""

    country_code: str | None
    is_vpn: bool = False
    is_proxy: bool = False


class IpIntelligencePort(Protocol):
    """Resolve an IP address to country and anonymizer flags, if known."""

    def lookup(self, address: IPv4Address | IPv6Address) -> IpIntelligence | None: ...
