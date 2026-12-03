"""IP intelligence adapters."""

from fraud_detection.adapters.outbound.ipintel.static import (
    StaticIpIntelligence,
    StaticIpNetwork,
)

__all__ = ["StaticIpIntelligence", "StaticIpNetwork"]
