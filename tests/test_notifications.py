from datetime import UTC, datetime

from fraud_detection.adapters.outbound import MockNotificationProvider
from fraud_detection.contracts.v1 import AlertEvent, AlertSeverity
from fraud_detection.notifications import (
    NotificationChannelConfig,
    NotificationConfig,
    NotificationDeliveryStatus,
    NotificationDispatchStatus,
    NotificationService,
)
from fraud_detection.ports.outbound import NotificationProviderFailure

_NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)


def build_alert(
    *,
    alert_id: str = "alert-1",
    event_type: str = "CRITICAL_FRAUD",
    severity: AlertSeverity = AlertSeverity.CRITICAL,
    message: str = "Synthetic alert",
) -> AlertEvent:
    return AlertEvent(
        alert_id=alert_id,
        event_type=event_type,
        severity=severity,
        transaction_id="txn-1",
        title="Synthetic fraud event",
        message=message,
        created_at=_NOW,
        correlation_id="corr-1",
    )


def test_notification_service_routes_by_event_and_severity() -> None:
    critical_provider = MockNotificationProvider()
    high_provider = MockNotificationProvider()
    config = NotificationConfig(
        channels=(
            NotificationChannelConfig(
                channel_id="critical-review",
                enabled=True,
                event_types=("CRITICAL_FRAUD",),
                severities=(AlertSeverity.CRITICAL,),
            ),
            NotificationChannelConfig(
                channel_id="high-review",
                enabled=True,
                event_types=("CRITICAL_FRAUD",),
                severities=(AlertSeverity.HIGH,),
            ),
            NotificationChannelConfig(
                channel_id="payment-blocked",
                enabled=True,
                event_types=("PAYMENT_BLOCKED",),
                severities=(AlertSeverity.CRITICAL,),
            ),
        )
    )
    service = NotificationService(
        config,
        {
            "critical-review": critical_provider,
            "high-review": high_provider,
            "payment-blocked": MockNotificationProvider(),
        },
        clock=lambda: _NOW,
    )

    result = service.dispatch(build_alert())

    assert result.status is NotificationDispatchStatus.DELIVERED
    assert len(result.deliveries) == 1
    assert result.deliveries[0].channel_id == "critical-review"
    assert result.deliveries[0].status is NotificationDeliveryStatus.DELIVERED
    assert result.deliveries[0].idempotency_key == "alert-1:critical-review"
    assert len(critical_provider.deliveries) == 1
    assert high_provider.deliveries == ()


def test_notification_service_sends_nothing_without_a_matching_route() -> None:
    provider = MockNotificationProvider()
    service = NotificationService(
        NotificationConfig(
            channels=(
                NotificationChannelConfig(
                    channel_id="critical-review",
                    enabled=True,
                    severities=(AlertSeverity.CRITICAL,),
                ),
            )
        ),
        {"critical-review": provider},
        clock=lambda: _NOW,
    )

    result = service.dispatch(
        build_alert(event_type="PAYMENT_BLOCKED", severity=AlertSeverity.LOW)
    )

    assert result.status is NotificationDispatchStatus.NO_ROUTE
    assert result.deliveries == ()
    assert provider.attempts == ()


def test_disabled_and_unconfigured_channels_do_not_send() -> None:
    disabled_provider = MockNotificationProvider()
    service = NotificationService(
        NotificationConfig(
            channels=(
                NotificationChannelConfig(
                    channel_id="disabled",
                    enabled=False,
                ),
                NotificationChannelConfig(
                    channel_id="unconfigured",
                    enabled=True,
                ),
            )
        ),
        {"disabled": disabled_provider},
        clock=lambda: _NOW,
    )

    result = service.dispatch(build_alert())

    assert result.status is NotificationDispatchStatus.FAILED
    assert [delivery.status for delivery in result.deliveries] == [
        NotificationDeliveryStatus.DISABLED,
        NotificationDeliveryStatus.UNCONFIGURED,
    ]
    assert result.deliveries[0].attempts == 0
    assert result.deliveries[1].failure_code == "provider_not_configured"
    assert disabled_provider.attempts == ()


def test_all_disabled_channels_report_disabled_without_sending() -> None:
    provider = MockNotificationProvider()
    service = NotificationService(
        NotificationConfig(
            channels=(NotificationChannelConfig(channel_id="review"),)
        ),
        {"review": provider},
        clock=lambda: _NOW,
    )

    result = service.dispatch(build_alert())

    assert result.status is NotificationDispatchStatus.DISABLED
    assert result.deliveries[0].status is NotificationDeliveryStatus.DISABLED
    assert provider.attempts == ()


def test_notification_dispatch_is_idempotent_and_rejects_alert_id_conflicts() -> None:
    provider = MockNotificationProvider()
    service = NotificationService(
        NotificationConfig(
            channels=(
                NotificationChannelConfig(
                    channel_id="review",
                    enabled=True,
                ),
            )
        ),
        {"review": provider},
        clock=lambda: _NOW,
    )
    event = build_alert()

    first = service.dispatch(event)
    replay = service.dispatch(event)
    conflict = service.dispatch(build_alert(message="changed payload"))

    assert first.status is NotificationDispatchStatus.DELIVERED
    assert replay.idempotent_replay is True
    assert replay.deliveries == first.deliveries
    assert conflict.status is NotificationDispatchStatus.CONFLICT
    assert conflict.failure_code == "alert_id_conflict"
    assert len(provider.attempts) == 1
    assert len(provider.deliveries) == 1


def test_notification_service_retries_only_retryable_provider_failures() -> None:
    provider = MockNotificationProvider(
        failures=(
            NotificationProviderFailure("temporary", retryable=True),
        )
    )
    service = NotificationService(
        NotificationConfig(
            channels=(
                NotificationChannelConfig(
                    channel_id="review",
                    enabled=True,
                ),
            ),
            max_retries=1,
        ),
        {"review": provider},
        clock=lambda: _NOW,
    )

    result = service.dispatch(build_alert())

    assert result.status is NotificationDispatchStatus.DELIVERED
    assert result.deliveries[0].attempts == 2
    assert len(provider.attempts) == 2
    assert len(provider.deliveries) == 1


def test_non_retryable_provider_failure_is_reported_without_false_success() -> None:
    provider = MockNotificationProvider(
        failures=(NotificationProviderFailure("rejected"),)
    )
    service = NotificationService(
        NotificationConfig(
            channels=(
                NotificationChannelConfig(
                    channel_id="review",
                    enabled=True,
                ),
            ),
            max_retries=3,
        ),
        {"review": provider},
        clock=lambda: _NOW,
    )

    result = service.dispatch(build_alert())

    assert result.status is NotificationDispatchStatus.FAILED
    assert result.deliveries[0].status is NotificationDeliveryStatus.FAILED
    assert result.deliveries[0].failure_code == "rejected"
    assert result.deliveries[0].attempts == 1
    assert provider.deliveries == ()
