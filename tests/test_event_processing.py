from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier, Lock
from threading import Event as ThreadEvent

import pytest
from pydantic import ValidationError

from fraud_detection.adapters.outbound import (
    EventQueueFull,
    InMemoryEventProvider,
)
from fraud_detection.application import (
    EventConsumer,
    EventProcessingFailure,
    EventProcessingStatus,
)
from fraud_detection.contracts.v1 import EventEnvelope, EventType
from fraud_detection.ports.outbound import EventDelivery

_NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)


def build_event(
    event_id: str = "event-1",
    *,
    transaction_id: str = "txn-1",
    correlation_id: str = "corr-1",
    payload: dict[str, str] | None = None,
) -> EventEnvelope:
    return EventEnvelope(
        event_id=event_id,
        event_type=EventType.PAYMENT_CREATED,
        occurred_at=_NOW,
        correlation_id=correlation_id,
        transaction_id=transaction_id,
        payload=payload or {"source": "synthetic"},
    )


class RecordingHandler:
    def __init__(self) -> None:
        self.events: list[EventEnvelope] = []
        self._lock = Lock()

    def handle(self, event: EventEnvelope) -> None:
        with self._lock:
            self.events.append(event.model_copy(deep=True))


def test_event_contract_is_versioned_json_and_validates_event_type() -> None:
    event = build_event()
    wire = event.model_dump(mode="json")

    assert wire["schema_version"] == 1
    assert wire["event_type"] == "PAYMENT_CREATED"
    assert EventEnvelope.model_validate_json(event.model_dump_json()) == event
    with pytest.raises(ValidationError):
        EventEnvelope.model_validate({**wire, "schema_version": 2})


def test_consumer_preserves_fifo_order_and_correlation() -> None:
    provider = InMemoryEventProvider()
    handler = RecordingHandler()
    consumer = EventConsumer(provider, handler)
    provider.publish(build_event("event-1", correlation_id="corr-a"))
    provider.publish(build_event("event-2", correlation_id="corr-b"))

    first = consumer.consume_one()
    second = consumer.consume_one()

    assert first.status is EventProcessingStatus.PROCESSED
    assert second.status is EventProcessingStatus.PROCESSED
    assert [event.event_id for event in handler.events] == ["event-1", "event-2"]
    assert [event.correlation_id for event in handler.events] == ["corr-a", "corr-b"]
    assert consumer.consume_one().status is EventProcessingStatus.IDLE


def test_duplicate_event_is_handled_once_and_acknowledged() -> None:
    provider = InMemoryEventProvider()
    handler = RecordingHandler()
    consumer = EventConsumer(provider, handler)
    event = build_event()
    provider.publish(event)
    provider.publish(event)

    first = consumer.consume_one()
    duplicate = consumer.consume_one()

    assert first.status is EventProcessingStatus.PROCESSED
    assert duplicate.status is EventProcessingStatus.DUPLICATE
    assert [item.event_id for item in handler.events] == ["event-1"]
    assert len(provider.acknowledged) == 2


def test_duplicate_fingerprint_ignores_json_object_key_order() -> None:
    provider = InMemoryEventProvider()
    handler = RecordingHandler()
    consumer = EventConsumer(provider, handler)
    provider.publish(build_event(payload={"first": "1", "second": "2"}))
    provider.publish(build_event(payload={"second": "2", "first": "1"}))

    assert consumer.consume_one().status is EventProcessingStatus.PROCESSED
    assert consumer.consume_one().status is EventProcessingStatus.DUPLICATE
    assert len(handler.events) == 1


def test_reused_event_id_with_different_payload_is_rejected() -> None:
    provider = InMemoryEventProvider()
    consumer = EventConsumer(provider, RecordingHandler())
    provider.publish(build_event())
    consumer.consume_one()
    provider.publish(build_event(payload={"source": "changed"}))

    result = consumer.consume_one()

    assert result.status is EventProcessingStatus.CONFLICT
    assert result.failure_code == "event_id_conflict"
    assert provider.rejected[-1][2] == "event_id_conflict"


def test_retryable_failure_is_retried_up_to_success() -> None:
    class FlakyHandler:
        attempts = 0

        def handle(self, event: EventEnvelope) -> None:
            self.attempts += 1
            if self.attempts == 1:
                raise EventProcessingFailure("temporary", retryable=True)

    provider = InMemoryEventProvider()
    handler = FlakyHandler()
    consumer = EventConsumer(provider, handler, max_attempts=2)
    provider.publish(build_event())

    retry = consumer.consume_one()
    processed = consumer.consume_one()

    assert retry.status is EventProcessingStatus.RETRY_SCHEDULED
    assert retry.failure_code == "temporary"
    assert processed.status is EventProcessingStatus.PROCESSED
    assert provider.retries[0][1:] == (1, "temporary")
    assert len(provider.acknowledged) == 1


def test_nonretryable_and_exhausted_failures_are_rejected() -> None:
    class FailingHandler:
        def __init__(self, *, retryable: bool) -> None:
            self.retryable = retryable
            self.attempts = 0

        def handle(self, event: EventEnvelope) -> None:
            self.attempts += 1
            raise EventProcessingFailure(
                "handler_unavailable",
                retryable=self.retryable,
            )

    provider = InMemoryEventProvider()
    handler = FailingHandler(retryable=False)
    consumer = EventConsumer(provider, handler, max_attempts=2)
    provider.publish(build_event())

    failed = consumer.consume_one()

    assert failed.status is EventProcessingStatus.REJECTED
    assert provider.rejected[-1][2] == "handler_unavailable"
    assert handler.attempts == 1

    retry_provider = InMemoryEventProvider()
    retry_handler = FailingHandler(retryable=True)
    retry_consumer = EventConsumer(retry_provider, retry_handler, max_attempts=2)
    retry_provider.publish(build_event("event-retry"))

    assert retry_consumer.consume_one().status is EventProcessingStatus.RETRY_SCHEDULED
    final = retry_consumer.consume_one()

    assert final.status is EventProcessingStatus.REJECTED
    assert final.failure_code == "handler_unavailable"
    assert retry_handler.attempts == 2


def test_concurrent_duplicate_claims_run_the_handler_once() -> None:
    class CountingProvider:
        def __init__(self, provider: InMemoryEventProvider) -> None:
            self.provider = provider
            self.both_claimed = ThreadEvent()
            self._claims = 0
            self._lock = Lock()

        def publish(self, event: EventEnvelope) -> None:
            self.provider.publish(event)

        def claim(self) -> EventDelivery | None:
            delivery = self.provider.claim()
            if delivery is not None:
                with self._lock:
                    self._claims += 1
                    if self._claims == 2:
                        self.both_claimed.set()
            return delivery

    class BlockingHandler:
        def __init__(self) -> None:
            self.entered = ThreadEvent()
            self.release = ThreadEvent()
            self.calls = 0

        def handle(self, event: EventEnvelope) -> None:
            self.calls += 1
            self.entered.set()
            if not self.release.wait(timeout=3):
                raise RuntimeError("handler release timed out")

    raw_provider = InMemoryEventProvider()
    provider = CountingProvider(raw_provider)
    handler = BlockingHandler()
    consumer = EventConsumer(provider, handler)
    event = build_event()
    provider.publish(event)
    provider.publish(event)

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(consumer.consume_one)
        assert handler.entered.wait(timeout=3)
        second = executor.submit(consumer.consume_one)
        assert provider.both_claimed.wait(timeout=3)
        handler.release.set()
        results = (first.result(timeout=3), second.result(timeout=3))

    assert sorted(result.status.value for result in results) == [
        "DUPLICATE",
        "PROCESSED",
    ]
    assert handler.calls == 1
    assert len(raw_provider.acknowledged) == 2


def test_distinct_events_can_be_processed_concurrently() -> None:
    barrier = Barrier(2)

    class ConcurrentHandler:
        def handle(self, event: EventEnvelope) -> None:
            barrier.wait(timeout=3)

    provider = InMemoryEventProvider()
    consumer = EventConsumer(provider, ConcurrentHandler())
    provider.publish(build_event("event-a"))
    provider.publish(build_event("event-b"))

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = tuple(
            future.result(timeout=4)
            for future in (
                executor.submit(consumer.consume_one),
                executor.submit(consumer.consume_one),
            )
        )

    assert all(result.status is EventProcessingStatus.PROCESSED for result in results)


def test_consumer_enforces_its_concurrency_bound() -> None:
    entered = ThreadEvent()
    release = ThreadEvent()

    class BlockingHandler:
        def handle(self, event: EventEnvelope) -> None:
            entered.set()
            if not release.wait(timeout=3):
                raise RuntimeError("handler release timed out")

    provider = InMemoryEventProvider()
    consumer = EventConsumer(provider, BlockingHandler(), max_concurrency=1)
    provider.publish(build_event("event-a"))
    provider.publish(build_event("event-b"))

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(consumer.consume_one)
        assert entered.wait(timeout=3)
        busy = consumer.consume_one()
        release.set()
        first_result = first.result(timeout=3)

    assert busy.status is EventProcessingStatus.BUSY
    assert provider.pending_count == 1
    assert first_result.status is EventProcessingStatus.PROCESSED
    assert consumer.consume_one().status is EventProcessingStatus.PROCESSED


def test_queue_and_idempotency_capacity_are_bounded() -> None:
    provider = InMemoryEventProvider(max_pending=1)
    provider.publish(build_event())
    with pytest.raises(EventQueueFull):
        provider.publish(build_event("event-2"))

    bounded_consumer = EventConsumer(
        provider,
        RecordingHandler(),
        max_idempotency_entries=1,
    )
    assert bounded_consumer.consume_one().status is EventProcessingStatus.PROCESSED
    provider.publish(build_event("event-3"))

    result = bounded_consumer.consume_one()

    assert result.status is EventProcessingStatus.CAPACITY_EXCEEDED
    assert provider.rejected[-1][2] == "idempotency_capacity_reached"


def test_provider_history_is_bounded() -> None:
    provider = InMemoryEventProvider(history_limit=1)
    consumer = EventConsumer(provider, RecordingHandler())
    provider.publish(build_event("event-1"))
    consumer.consume_one()
    provider.publish(build_event("event-2"))
    consumer.consume_one()

    assert [event.event_id for event in provider.published] == ["event-2"]
    assert [event.event_id for event in provider.acknowledged] == ["event-2"]


def test_retry_is_rejected_if_pending_queue_fills() -> None:
    provider = InMemoryEventProvider(max_pending=1)

    class QueueFillingHandler:
        def handle(self, event: EventEnvelope) -> None:
            provider.publish(build_event("event-pending"))
            raise EventProcessingFailure("temporary", retryable=True)

    consumer = EventConsumer(provider, QueueFillingHandler(), max_attempts=2)
    provider.publish(build_event())

    result = consumer.consume_one()

    assert result.status is EventProcessingStatus.REJECTED
    assert result.failure_code == "retry_capacity_exceeded"
    assert provider.rejected[-1][2] == "event_queue_capacity_reached"
    assert provider.pending_count == 1


def test_unexpected_handler_error_is_rejected_and_propagated() -> None:
    class CrashingHandler:
        def handle(self, event: EventEnvelope) -> None:
            raise RuntimeError("unexpected handler error")

    provider = InMemoryEventProvider()
    consumer = EventConsumer(provider, CrashingHandler())
    provider.publish(build_event())

    with pytest.raises(RuntimeError, match="unexpected handler error"):
        consumer.consume_one()

    assert provider.rejected[-1][2] == "handler_error"
