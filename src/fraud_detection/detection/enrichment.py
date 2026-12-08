"""Derive fraud signals from raw transaction facts and the customer's history.

A host application sends only what it observed: customer, amount, device id, IP
address and billing country. This module works out the rest (is the device new,
is the IP a VPN, how many attempts just happened, is the amount unusual) so that
callers never have to label a payment as risky themselves. Any signal a caller
supplies for a field computed here is overwritten.
"""

import logging
from dataclasses import dataclass
from datetime import timedelta
from statistics import fmean

from fraud_detection.contracts.v1 import (
    CustomerContext,
    DeviceContext,
    FraudDecision,
    IpContext,
    TransactionRequest,
)
from fraud_detection.detection.models import DERIVED_SIGNALS_KEY, DerivedSignals
from fraud_detection.ports.outbound import (
    HistoryRecord,
    IpIntelligencePort,
    TransactionHistoryPort,
)

_LOGGER = logging.getLogger(__name__)
_APPROVED = "ALLOW"


@dataclass(frozen=True, slots=True)
class EnrichmentConfig:
    """Look-back windows used when comparing a payment with past behavior."""

    velocity_window_minutes: int = 10
    history_lookback_days: int = 90
    history_limit: int = 500

    def __post_init__(self) -> None:
        if (
            self.velocity_window_minutes < 1
            or self.history_lookback_days < 1
            or self.history_limit < 1
        ):
            raise ValueError("enrichment windows and limits must be positive")


class SignalEnricher:
    """Fill a request's context with signals computed from history and IP data."""

    def __init__(
        self,
        history: TransactionHistoryPort,
        ip_intelligence: IpIntelligencePort | None = None,
        config: EnrichmentConfig | None = None,
    ) -> None:
        self._history = history
        self._ip_intelligence = ip_intelligence
        self._config = config or EnrichmentConfig()

    def enrich(self, request: TransactionRequest, tenant_id: str) -> TransactionRequest:
        now = request.timestamp
        config = self._config
        past = [
            record
            for record in self._history.recent(
                tenant_id,
                request.customer_id,
                since=now - timedelta(days=config.history_lookback_days),
                limit=config.history_limit,
            )
            if record.transaction_id != request.transaction_id
            and record.occurred_at <= now
        ]
        window_start = now - timedelta(minutes=config.velocity_window_minutes)
        attempts = 1 + sum(1 for record in past if record.occurred_at >= window_start)

        # Only approved payments build trust: a blocked attempt must not teach the
        # agent that its device, country or amount is normal.
        approved = [record for record in past if record.decision == _APPROVED]
        same_currency = [
            record.amount_minor
            for record in approved
            if record.currency == request.currency
        ]
        average = round(fmean(same_currency)) if same_currency else None
        ratio = (
            round(request.amount_minor / average, 2)
            if average is not None and average > 0
            else None
        )

        context = request.context
        device = context.device
        device_id = device.device_id if device is not None else None
        known_devices = {
            record.device_id for record in approved if record.device_id is not None
        }
        device_is_new = None if device_id is None else device_id not in known_devices

        ip_context = context.ip
        intelligence = None
        if (
            self._ip_intelligence is not None
            and ip_context is not None
            and ip_context.ip_address is not None
        ):
            intelligence = self._ip_intelligence.lookup(ip_context.ip_address)

        billing_country = (
            context.location.country_code if context.location is not None else None
        )
        if intelligence is not None:
            ip_country: str | None = intelligence.country_code
            is_vpn: bool | None = intelligence.is_vpn
            is_proxy: bool | None = intelligence.is_proxy
        else:
            ip_country, is_vpn, is_proxy = None, None, None

        signals = DerivedSignals(
            attempts_in_window=attempts,
            window_minutes=config.velocity_window_minutes,
            approved_history_count=len(approved),
            average_amount_minor=average,
            amount_ratio=ratio,
            device_id_present=device_id is not None,
            device_is_new=device_is_new,
            known_device_count=len(known_devices),
            ip_lookup_performed=intelligence is not None,
            ip_country=ip_country,
            ip_is_vpn=is_vpn,
            ip_is_proxy=is_proxy,
            billing_country=billing_country,
        )

        new_device = (
            DeviceContext(
                device_id=device_id,
                fingerprint=device.fingerprint if device is not None else None,
                first_seen_at=None,
                is_new=device_is_new,
            )
            if device is not None
            else None
        )
        new_ip = (
            IpContext(
                ip_address=ip_context.ip_address,
                country_code=ip_country,
                is_vpn=is_vpn,
                is_proxy=is_proxy,
                metadata=ip_context.metadata,
            )
            if ip_context is not None
            else None
        )
        customer = (context.customer or CustomerContext()).model_copy(
            update={"previous_transaction_count": len(past)}
        )
        metadata = dict(context.metadata)
        metadata[DERIVED_SIGNALS_KEY] = signals.model_dump(mode="json")
        enriched_context = context.model_copy(
            update={
                "device": new_device,
                "ip": new_ip,
                "customer": customer,
                "metadata": metadata,
            }
        )
        return request.model_copy(update={"context": enriched_context})

    def record(
        self,
        tenant_id: str,
        request: TransactionRequest,
        decision: FraudDecision,
    ) -> None:
        """Remember this attempt so later payments can be compared with it."""
        signals = request.context.metadata.get(DERIVED_SIGNALS_KEY)
        ip_country = signals.get("ip_country") if isinstance(signals, dict) else None
        device = request.context.device
        location = request.context.location
        try:
            self._history.record(
                tenant_id,
                request.customer_id,
                HistoryRecord(
                    transaction_id=request.transaction_id,
                    occurred_at=request.timestamp,
                    amount_minor=request.amount_minor,
                    currency=request.currency,
                    decision=decision.decision.value,
                    device_id=device.device_id if device is not None else None,
                    ip_country=ip_country if isinstance(ip_country, str) else None,
                    billing_country=(
                        location.country_code if location is not None else None
                    ),
                ),
            )
        except Exception:
            # A history outage must not turn a fraud decision into an error.
            _LOGGER.exception("Could not record transaction history")
