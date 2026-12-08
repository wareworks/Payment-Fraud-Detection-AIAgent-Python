"""IP intelligence from a fixed table of networks.

This is the reference adapter and the demo's data source. A production system
would implement ``IpIntelligencePort`` over a geolocation database and an
anonymizer/reputation feed instead.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network

from fraud_detection.ports.outbound import IpIntelligence

type Network = IPv4Network | IPv6Network


@dataclass(frozen=True, slots=True)
class StaticIpNetwork:
    network: Network
    intelligence: IpIntelligence


class StaticIpIntelligence:
    """Longest-prefix match over a configured table."""

    def __init__(self, networks: Iterable[StaticIpNetwork]) -> None:
        self._networks = sorted(
            networks, key=lambda entry: entry.network.prefixlen, reverse=True
        )

    def lookup(self, address: IPv4Address | IPv6Address) -> IpIntelligence | None:
        for entry in self._networks:
            if address.version == entry.network.version and address in entry.network:
                return entry.intelligence
        return None
