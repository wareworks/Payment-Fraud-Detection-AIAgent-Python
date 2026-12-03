from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event

from fraud_detection.adapters.outbound.actions import (
    MockActionFailure,
    MockPaymentActionAdapter,
)
from fraud_detection.contracts.v1 import (
    PaymentAction,
    PaymentActionOutcome,
    PaymentActionStatus,
    PaymentActionType,
)
from fraud_detection.ports.outbound import PaymentActionAuthorization, PaymentActionPort

_REQUESTED_AT = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
_AUTHORIZED_AT = datetime(2026, 12, 3, 12, 1, tzinfo=UTC)
_COMPLETED_AT = datetime(2026, 12, 3, 12, 2, tzinfo=UTC)


def build_action(
    *,
    action_id: str = "action-1",
    idempotency_key: str = "idem-1",
    action_type: PaymentActionType = PaymentActionType.HOLD,
    status: PaymentActionStatus = PaymentActionStatus.REQUESTED,
    correlation_id: str | None = "corr-1",
) -> PaymentAction:
    return PaymentAction(
        action_id=action_id,
        transaction_id="txn-1",
        action_type=action_type,
        status=status,
        idempotency_key=idempotency_key,
        correlation_id=correlation_id,
        requested_at=_REQUESTED_AT,
    )


def authorize(action: PaymentAction) -> PaymentActionAuthorization:
    if action.correlation_id is None:
        raise ValueError("test action must have a correlation ID")
    return PaymentActionAuthorization(
        authorization_id="authorization-1",
        authorized_by="analyst-1",
        action_id=action.action_id,
        transaction_id=action.transaction_id,
        idempotency_key=action.idempotency_key,
        correlation_id=action.correlation_id,
        authorized_at=_AUTHORIZED_AT,
    )


class RecordingExecutor:
    def __init__(self, outcomes: tuple[Exception, ...] = ()) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[PaymentAction] = []
        self.timeouts: list[float] = []

    def execute(self, action: PaymentAction, *, timeout_seconds: float) -> None:
        self.calls.append(action)
        self.timeouts.append(timeout_seconds)
        if self.outcomes:
            raise self.outcomes.pop(0)


def test_mock_adapter_defaults_to_enforcement_disabled() -> None:
    executor = RecordingExecutor()
    adapter: PaymentActionPort = MockPaymentActionAdapter(
        executor=executor,
        clock=lambda: _COMPLETED_AT,
    )
    action = build_action()

    result = adapter.execute(action, authorize(action))

    assert result.outcome is PaymentActionOutcome.DISABLED
    assert result.action.status is PaymentActionStatus.REQUESTED
    assert result.failure_code == "enforcement_disabled"
    assert result.attempts == 0
    assert result.completed_at == _COMPLETED_AT
    assert executor.calls == []


def test_mock_adapter_rejects_missing_or_mismatched_authorization() -> None:
    executor = RecordingExecutor()
    adapter = MockPaymentActionAdapter(
        enforcement_enabled=True,
        executor=executor,
        clock=lambda: _COMPLETED_AT,
    )
    action = build_action()
    mismatched = PaymentActionAuthorization(
        authorization_id="authorization-1",
        authorized_by="analyst-1",
        action_id="different-action",
        transaction_id=action.transaction_id,
        idempotency_key=action.idempotency_key,
        correlation_id=action.correlation_id or "",
        authorized_at=_AUTHORIZED_AT,
    )

    missing_result = adapter.execute(action)
    mismatch_result = adapter.execute(action, mismatched)
    future_result = adapter.execute(
        action,
        PaymentActionAuthorization(
            authorization_id="authorization-2",
            authorized_by="analyst-1",
            action_id=action.action_id,
            transaction_id=action.transaction_id,
            idempotency_key=action.idempotency_key,
            correlation_id=action.correlation_id or "",
            authorized_at=_COMPLETED_AT + timedelta(seconds=1),
        ),
    )

    assert missing_result.outcome is PaymentActionOutcome.REJECTED
    assert missing_result.failure_code == "authorization_required"
    assert mismatch_result.outcome is PaymentActionOutcome.REJECTED
    assert mismatch_result.failure_code == "authorization_mismatch"
    assert future_result.failure_code == "authorization_not_yet_valid"
    assert executor.calls == []


def test_mock_adapter_executes_once_and_replays_idempotently() -> None:
    executor = RecordingExecutor()
    adapter = MockPaymentActionAdapter(
        enforcement_enabled=True,
        executor=executor,
        timeout_seconds=0.25,
        clock=lambda: _COMPLETED_AT,
    )
    action = build_action()
    authorization = authorize(action)

    result = adapter.execute(action, authorization)
    result.action.status = PaymentActionStatus.FAILED
    replay = adapter.execute(action, authorization)

    assert result.outcome is PaymentActionOutcome.SUCCEEDED
    assert replay.action.status is PaymentActionStatus.SUCCEEDED
    assert result.action.action_id == "action-1"
    assert result.action.transaction_id == "txn-1"
    assert result.action.correlation_id == "corr-1"
    assert result.action.idempotency_key == "idem-1"
    assert result.authorization_id == "authorization-1"
    assert result.authorized_by == "analyst-1"
    assert result.attempts == 1
    assert result.idempotent_replay is False
    assert replay.idempotent_replay is True
    assert result.action.status is PaymentActionStatus.FAILED
    assert len(executor.calls) == 1
    assert executor.timeouts == [0.25]


def test_mock_adapter_serializes_concurrent_duplicate_actions() -> None:
    entered_executor = Event()
    release_executor = Event()

    class BlockingExecutor:
        def __init__(self) -> None:
            self.calls = 0

        def execute(
            self, action: PaymentAction, *, timeout_seconds: float
        ) -> None:
            self.calls += 1
            entered_executor.set()
            release_executor.wait(timeout=2)

    executor = BlockingExecutor()
    adapter = MockPaymentActionAdapter(
        enforcement_enabled=True,
        executor=executor,
        clock=lambda: _COMPLETED_AT,
    )
    action = build_action()
    authorization = authorize(action)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(adapter.execute, action, authorization)
        assert entered_executor.wait(timeout=2)
        second = pool.submit(adapter.execute, action, authorization)
        release_executor.set()
        first_result = first.result(timeout=2)
        second_result = second.result(timeout=2)

    assert first_result.outcome is PaymentActionOutcome.SUCCEEDED
    assert second_result.idempotent_replay is True
    assert executor.calls == 1


def test_mock_adapter_rejects_idempotency_and_action_id_conflicts() -> None:
    adapter = MockPaymentActionAdapter(
        enforcement_enabled=True,
        clock=lambda: _COMPLETED_AT,
    )
    first_action = build_action()
    adapter.execute(first_action, authorize(first_action))

    same_key_changed_request = build_action(action_type=PaymentActionType.BLOCK)
    same_key_result = adapter.execute(
        same_key_changed_request, authorize(same_key_changed_request)
    )
    same_action_new_key = build_action(idempotency_key="idem-2")
    new_key_result = adapter.execute(
        same_action_new_key, authorize(same_action_new_key)
    )

    assert same_key_result.outcome is PaymentActionOutcome.REJECTED
    assert same_key_result.failure_code == "idempotency_conflict"
    assert new_key_result.outcome is PaymentActionOutcome.REJECTED
    assert new_key_result.failure_code == "action_id_conflict"


def test_mock_adapter_retries_retryable_failures_and_records_attempts() -> None:
    executor = RecordingExecutor(
        outcomes=(MockActionFailure("temporary", retryable=True),)
    )
    adapter = MockPaymentActionAdapter(
        enforcement_enabled=True,
        max_retries=1,
        executor=executor,
        clock=lambda: _COMPLETED_AT,
    )
    action = build_action()

    result = adapter.execute(action, authorize(action))

    assert result.outcome is PaymentActionOutcome.SUCCEEDED
    assert result.action.status is PaymentActionStatus.SUCCEEDED
    assert result.attempts == 2
    assert len(executor.calls) == 2


def test_mock_adapter_reports_timeout_and_caches_final_failure() -> None:
    executor = RecordingExecutor(
        outcomes=(TimeoutError(), TimeoutError(), TimeoutError())
    )
    adapter = MockPaymentActionAdapter(
        enforcement_enabled=True,
        max_retries=1,
        executor=executor,
        clock=lambda: _COMPLETED_AT,
    )
    action = build_action()
    authorization = authorize(action)

    result = adapter.execute(action, authorization)
    replay = adapter.execute(action, authorization)

    assert result.outcome is PaymentActionOutcome.TIMED_OUT
    assert result.action.status is PaymentActionStatus.FAILED
    assert result.failure_code == "timeout"
    assert result.attempts == 2
    assert replay.idempotent_replay is True
    assert len(executor.calls) == 2


def test_mock_adapter_records_failure_and_rejects_terminal_input() -> None:
    executor = RecordingExecutor(outcomes=(MockActionFailure("declined"),))
    adapter = MockPaymentActionAdapter(
        enforcement_enabled=True,
        executor=executor,
        clock=lambda: _COMPLETED_AT,
    )
    action = build_action()

    failure = adapter.execute(action, authorize(action))
    terminal_replay = adapter.execute(failure.action, authorize(action))

    assert failure.outcome is PaymentActionOutcome.FAILED
    assert failure.action.status is PaymentActionStatus.FAILED
    assert failure.failure_code == "declined"
    assert failure.attempts == 1
    assert terminal_replay.outcome is PaymentActionOutcome.REJECTED
    assert terminal_replay.failure_code == "action_not_requested"
    assert len(executor.calls) == 1
