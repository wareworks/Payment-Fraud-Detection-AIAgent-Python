from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from fraud_detection.adapters.outbound import MockPaymentGateway
from fraud_detection.gateways import (
    GatewayOperation,
    GatewayOperationOutcome,
    GatewayPaymentStatus,
    PaymentGatewayRequest,
)
from fraud_detection.ports.outbound import PaymentGatewayPort

_COMPLETED_AT = datetime(2026, 12, 3, 12, 2, tzinfo=UTC)


def build_request(
    operation: GatewayOperation,
    *,
    idempotency_key: str,
    payment_id: str = "pay-1",
    transaction_id: str = "txn-1",
    amount_minor: int | None = None,
    correlation_id: str = "corr-1",
    payment_method_ref: str | None = None,
) -> PaymentGatewayRequest:
    if operation is GatewayOperation.AUTHORIZE:
        amount_minor = amount_minor if amount_minor is not None else 1_000
        payment_method_ref = payment_method_ref or "mock_pm_token_1"
    elif operation in {GatewayOperation.CAPTURE, GatewayOperation.REFUND}:
        amount_minor = amount_minor if amount_minor is not None else 1_000
    return PaymentGatewayRequest(
        operation=operation,
        payment_id=payment_id,
        transaction_id=transaction_id,
        idempotency_key=idempotency_key,
        correlation_id=correlation_id,
        currency="INR",
        amount_minor=amount_minor,
        payment_method_ref=payment_method_ref,
    )


def test_mock_gateway_simulates_full_payment_lifecycle() -> None:
    gateway: PaymentGatewayPort = MockPaymentGateway(
        clock=lambda: _COMPLETED_AT
    )
    requests = (
        build_request(GatewayOperation.AUTHORIZE, idempotency_key="authorize"),
        build_request(GatewayOperation.HOLD, idempotency_key="hold"),
        build_request(GatewayOperation.RELEASE, idempotency_key="release"),
        build_request(
            GatewayOperation.CAPTURE,
            idempotency_key="capture",
            amount_minor=900,
        ),
        build_request(
            GatewayOperation.REFUND,
            idempotency_key="refund-1",
            amount_minor=250,
        ),
        build_request(
            GatewayOperation.REFUND,
            idempotency_key="refund-2",
            amount_minor=650,
        ),
        build_request(GatewayOperation.CHARGEBACK, idempotency_key="chargeback"),
    )

    results = [gateway.execute(request) for request in requests]

    assert [result.payment_status for result in results] == [
        GatewayPaymentStatus.AUTHORIZED,
        GatewayPaymentStatus.HELD,
        GatewayPaymentStatus.AUTHORIZED,
        GatewayPaymentStatus.CAPTURED,
        GatewayPaymentStatus.PARTIALLY_REFUNDED,
        GatewayPaymentStatus.REFUNDED,
        GatewayPaymentStatus.CHARGEBACK,
    ]
    assert all(
        result.outcome is GatewayOperationOutcome.SUCCEEDED for result in results
    )
    assert all(result.completed_at == _COMPLETED_AT for result in results)
    assert all(result.correlation_id == "corr-1" for result in results)
    assert results[4].refunded_amount_minor == 250
    assert results[5].refunded_amount_minor == 900
    assert results[6].gateway_reference is not None


def test_mock_gateway_blocks_held_payment_and_rejects_later_release() -> None:
    gateway = MockPaymentGateway(clock=lambda: _COMPLETED_AT)
    gateway.execute(
        build_request(GatewayOperation.AUTHORIZE, idempotency_key="authorize")
    )
    gateway.execute(build_request(GatewayOperation.HOLD, idempotency_key="hold"))

    blocked = gateway.execute(
        build_request(GatewayOperation.BLOCK, idempotency_key="block")
    )
    released = gateway.execute(
        build_request(GatewayOperation.RELEASE, idempotency_key="release")
    )

    assert blocked.payment_status is GatewayPaymentStatus.BLOCKED
    assert released.outcome is GatewayOperationOutcome.REJECTED
    assert released.failure_code == "invalid_payment_state"
    assert released.payment_status is GatewayPaymentStatus.BLOCKED


def test_mock_gateway_replays_idempotently_and_rejects_key_conflicts() -> None:
    gateway = MockPaymentGateway(clock=lambda: _COMPLETED_AT)
    request = build_request(
        GatewayOperation.AUTHORIZE, idempotency_key="same-key"
    )

    first = gateway.execute(request)
    replay = gateway.execute(request)
    conflict = gateway.execute(
        build_request(
            GatewayOperation.AUTHORIZE,
            idempotency_key="same-key",
            amount_minor=1_001,
        )
    )

    assert first.outcome is GatewayOperationOutcome.SUCCEEDED
    assert first.idempotent_replay is False
    assert replay.idempotent_replay is True
    assert replay.gateway_reference == first.gateway_reference
    assert conflict.outcome is GatewayOperationOutcome.REJECTED
    assert conflict.failure_code == "idempotency_conflict"
    assert conflict.gateway_reference is None


def test_mock_gateway_scripted_authorization_failure_is_cached() -> None:
    gateway = MockPaymentGateway(
        scripted_failures={GatewayOperation.AUTHORIZE: ("declined",)},
        clock=lambda: _COMPLETED_AT,
    )
    request = build_request(
        GatewayOperation.AUTHORIZE, idempotency_key="authorize"
    )

    failed = gateway.execute(request)
    replay = gateway.execute(request)
    second_authorization = gateway.execute(
        build_request(
            GatewayOperation.AUTHORIZE, idempotency_key="authorize-again"
        )
    )

    assert failed.outcome is GatewayOperationOutcome.FAILED
    assert failed.failure_code == "declined"
    assert failed.payment_status is GatewayPaymentStatus.FAILED
    assert replay.idempotent_replay is True
    assert second_authorization.failure_code == "payment_already_exists"
    assert second_authorization.outcome is GatewayOperationOutcome.REJECTED


def test_mock_gateway_scripted_capture_failure_does_not_change_payment_state() -> None:
    gateway = MockPaymentGateway(
        scripted_failures={GatewayOperation.CAPTURE: ("temporary_failure",)},
        clock=lambda: _COMPLETED_AT,
    )
    gateway.execute(
        build_request(GatewayOperation.AUTHORIZE, idempotency_key="authorize")
    )

    failed_capture = gateway.execute(
        build_request(GatewayOperation.CAPTURE, idempotency_key="capture-1")
    )
    successful_capture = gateway.execute(
        build_request(GatewayOperation.CAPTURE, idempotency_key="capture-2")
    )

    assert failed_capture.outcome is GatewayOperationOutcome.FAILED
    assert failed_capture.payment_status is GatewayPaymentStatus.AUTHORIZED
    assert failed_capture.captured_amount_minor == 0
    assert successful_capture.outcome is GatewayOperationOutcome.SUCCEEDED
    assert successful_capture.payment_status is GatewayPaymentStatus.CAPTURED


def test_mock_gateway_rejects_invalid_transitions_and_real_payment_references() -> None:
    gateway = MockPaymentGateway(clock=lambda: _COMPLETED_AT)
    unknown_capture = gateway.execute(
        build_request(GatewayOperation.CAPTURE, idempotency_key="capture")
    )
    real_payment_reference = gateway.execute(
        build_request(
            GatewayOperation.AUTHORIZE,
            idempotency_key="authorize",
            payment_method_ref="card-token-from-provider",
        )
    )
    incomplete_mock_reference = gateway.execute(
        build_request(
            GatewayOperation.AUTHORIZE,
            idempotency_key="authorize-incomplete-mock",
            payment_id="pay-incomplete-mock",
            payment_method_ref="mock_pm_",
        )
    )
    authorization = gateway.execute(
        build_request(
            GatewayOperation.AUTHORIZE,
            idempotency_key="authorize-valid",
            payment_id="pay-2",
        )
    )
    excessive_capture = gateway.execute(
        build_request(
            GatewayOperation.CAPTURE,
            idempotency_key="excessive-capture",
            payment_id="pay-2",
            amount_minor=1_001,
        )
    )

    assert unknown_capture.failure_code == "payment_not_found"
    assert real_payment_reference.failure_code == "mock_payment_method_required"
    assert real_payment_reference.payment_status is None
    assert incomplete_mock_reference.failure_code == "mock_payment_method_required"
    assert authorization.outcome is GatewayOperationOutcome.SUCCEEDED
    assert excessive_capture.failure_code == "amount_exceeds_authorized"
    assert excessive_capture.payment_status is GatewayPaymentStatus.AUTHORIZED


def test_mock_gateway_serializes_concurrent_duplicate_requests() -> None:
    gateway = MockPaymentGateway(clock=lambda: _COMPLETED_AT)
    request = build_request(
        GatewayOperation.AUTHORIZE, idempotency_key="concurrent"
    )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(gateway.execute, [request] * 8))

    assert all(
        result.outcome is GatewayOperationOutcome.SUCCEEDED for result in results
    )
    assert sum(not result.idempotent_replay for result in results) == 1
