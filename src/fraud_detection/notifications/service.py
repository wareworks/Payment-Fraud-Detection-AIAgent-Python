"""Configuration-driven routing of alert events to injected providers."""

import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from threading import Lock

from fraud_detection.contracts.v1 import AlertEvent
from fraud_detection.notifications.models import (
    NotificationChannelConfig,
    NotificationConfig,
    NotificationDeliveryResult,
    NotificationDeliveryStatus,
    NotificationDispatchResult,
    NotificationDispatchStatus,
)
from fraud_detection.ports.outbound.notifications import (
    NotificationProvider,
    NotificationProviderFailure,
)


class NotificationService:
    """Route alerts by event/severity with explicitly enabled providers."""

    def __init__(
        self,
        config: NotificationConfig,
        providers: Mapping[str, NotificationProvider] | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._config = NotificationConfig.model_validate(config.model_dump())
        self._providers = dict(providers or {})
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = Lock()
        self._results_by_alert: dict[str, tuple[str, NotificationDispatchResult]] = {}

    def dispatch(self, event: AlertEvent) -> NotificationDispatchResult:
        event = event.model_copy(deep=True)
        fingerprint = _fingerprint(event)
        with self._lock:
            previous = self._results_by_alert.get(event.alert_id)
            if previous is not None:
                previous_fingerprint, previous_result = previous
                if previous_fingerprint != fingerprint:
                    return NotificationDispatchResult(
                        alert_id=event.alert_id,
                        status=NotificationDispatchStatus.CONFLICT,
                        completed_at=self._now(),
                        failure_code="alert_id_conflict",
                    )
                return previous_result.model_copy(
                    update={"idempotent_replay": True},
                    deep=True,
                )

            matching_channels = tuple(
                channel
                for channel in self._config.channels
                if channel.matches(event.event_type, event.severity)
            )
            result = self._dispatch(event, matching_channels)
            self._results_by_alert[event.alert_id] = (fingerprint, result)
            return result.model_copy(deep=True)

    def _dispatch(
        self,
        event: AlertEvent,
        channels: tuple[NotificationChannelConfig, ...],
    ) -> NotificationDispatchResult:
        if not channels:
            return NotificationDispatchResult(
                alert_id=event.alert_id,
                status=NotificationDispatchStatus.NO_ROUTE,
                completed_at=self._now(),
            )

        deliveries = tuple(
            self._deliver_to_channel(event, channel) for channel in channels
        )
        statuses = tuple(delivery.status for delivery in deliveries)
        if all(status is NotificationDeliveryStatus.DISABLED for status in statuses):
            dispatch_status = NotificationDispatchStatus.DISABLED
        elif all(
            status is NotificationDeliveryStatus.DELIVERED for status in statuses
        ):
            dispatch_status = NotificationDispatchStatus.DELIVERED
        elif any(
            status is NotificationDeliveryStatus.DELIVERED for status in statuses
        ):
            dispatch_status = NotificationDispatchStatus.PARTIAL_FAILURE
        else:
            dispatch_status = NotificationDispatchStatus.FAILED

        return NotificationDispatchResult(
            alert_id=event.alert_id,
            status=dispatch_status,
            deliveries=deliveries,
            completed_at=self._now(),
        )

    def _deliver_to_channel(
        self, event: AlertEvent, channel: NotificationChannelConfig
    ) -> NotificationDeliveryResult:
        idempotency_key = f"{event.alert_id}:{channel.channel_id}"
        if not channel.enabled:
            return self._delivery_result(
                channel.channel_id,
                idempotency_key,
                NotificationDeliveryStatus.DISABLED,
                0,
                failure_code="channel_disabled",
            )

        provider = self._providers.get(channel.channel_id)
        if provider is None:
            return self._delivery_result(
                channel.channel_id,
                idempotency_key,
                NotificationDeliveryStatus.UNCONFIGURED,
                0,
                failure_code="provider_not_configured",
            )

        for attempts in range(1, self._config.max_retries + 2):
            try:
                provider_reference = provider.send(
                    event, idempotency_key=idempotency_key
                )
            except NotificationProviderFailure as failure:
                if failure.retryable and attempts <= self._config.max_retries:
                    continue
                return self._delivery_result(
                    channel.channel_id,
                    idempotency_key,
                    NotificationDeliveryStatus.FAILED,
                    attempts,
                    failure_code=failure.failure_code,
                )
            return self._delivery_result(
                channel.channel_id,
                idempotency_key,
                NotificationDeliveryStatus.DELIVERED,
                attempts,
                provider_reference=provider_reference,
            )

        raise RuntimeError("notification retry loop ended without a result")

    def _delivery_result(
        self,
        channel_id: str,
        idempotency_key: str,
        status: NotificationDeliveryStatus,
        attempts: int,
        *,
        provider_reference: str | None = None,
        failure_code: str | None = None,
    ) -> NotificationDeliveryResult:
        return NotificationDeliveryResult(
            channel_id=channel_id,
            idempotency_key=idempotency_key,
            status=status,
            attempts=attempts,
            completed_at=self._now(),
            provider_reference=provider_reference,
            failure_code=failure_code,
        )

    def _now(self) -> datetime:
        return self._clock()


def _fingerprint(event: AlertEvent) -> str:
    return json.dumps(
        event.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
    )
