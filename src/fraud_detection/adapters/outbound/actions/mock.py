"""In-process payment-action adapter with no gateway or host access."""

import json
import math
from collections.abc import Callable
from datetime import UTC, datetime
from threading import Lock
from typing import Protocol

from fraud_detection.contracts.v1 import (
    PaymentAction,
    PaymentActionOutcome,
    PaymentActionResult,
    PaymentActionStatus,
)
from fraud_detection.ports.outbound.payment_actions import (
    PaymentActionAuthorization,
)


class MockActionFailure(Exception):
    """A controlled mock execution failure with an explicit retry policy."""

    def __init__(self, failure_code: str, *, retryable: bool = False) -> None:
        if not isinstance(failure_code, str) or not failure_code.strip():
            raise ValueError("failure_code must not be empty")
        if not isinstance(retryable, bool):
            raise TypeError("retryable must be a boolean")
        super().__init__(failure_code)
        self.failure_code = failure_code
        self.retryable = retryable


class MockActionExecutor(Protocol):
    def execute(self, action: PaymentAction, *, timeout_seconds: float) -> None: ...


class _NoOpMockExecutor:
    def execute(self, action: PaymentAction, *, timeout_seconds: float) -> None:
        return None


class MockPaymentActionAdapter:
    """Execute authorized mock actions in memory; enforcement is off by default."""

    def __init__(
        self,
        *,
        enforcement_enabled: bool = False,
        timeout_seconds: float = 1.0,
        max_retries: int = 0,
        executor: MockActionExecutor | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(enforcement_enabled, bool):
            raise TypeError("enforcement_enabled must be a boolean")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be finite and positive")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int):
            raise TypeError("max_retries must be an integer")
        if max_retries < 0:
            raise ValueError("max_retries must not be negative")

        self._enforcement_enabled = enforcement_enabled
        self._timeout_seconds = float(timeout_seconds)
        self._max_retries = max_retries
        self._executor = (
            executor if executor is not None else _NoOpMockExecutor()
        )
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = Lock()
        self._results_by_idempotency_key: dict[
            str, tuple[str, PaymentActionResult]
        ] = {}
        self._idempotency_key_by_action_id: dict[str, str] = {}

    def execute(
        self,
        action: PaymentAction,
        authorization: PaymentActionAuthorization | None = None,
    ) -> PaymentActionResult:
        action = action.model_copy(deep=True)
        with self._lock:
            if action.status is not PaymentActionStatus.REQUESTED:
                return self._unexecuted_result(
                    action, PaymentActionOutcome.REJECTED, "action_not_requested"
                )
            if not self._enforcement_enabled:
                return self._unexecuted_result(
                    action, PaymentActionOutcome.DISABLED, "enforcement_disabled"
                )
            if not action.correlation_id:
                return self._unexecuted_result(
                    action, PaymentActionOutcome.REJECTED, "correlation_id_required"
                )
            if authorization is None:
                return self._unexecuted_result(
                    action, PaymentActionOutcome.REJECTED, "authorization_required"
                )
            if not authorization.matches(action):
                return self._unexecuted_result(
                    action, PaymentActionOutcome.REJECTED, "authorization_mismatch"
                )
            if authorization.authorized_at > self._clock():
                return self._unexecuted_result(
                    action,
                    PaymentActionOutcome.REJECTED,
                    "authorization_not_yet_valid",
                )

            fingerprint = _fingerprint(action)
            prior = self._results_by_idempotency_key.get(action.idempotency_key)
            if prior is not None:
                prior_fingerprint, prior_result = prior
                if prior_fingerprint != fingerprint:
                    return self._unexecuted_result(
                        action, PaymentActionOutcome.REJECTED, "idempotency_conflict"
                    )
                return prior_result.model_copy(
                    update={"idempotent_replay": True},
                    deep=True,
                )

            prior_key = self._idempotency_key_by_action_id.get(action.action_id)
            if prior_key is not None and prior_key != action.idempotency_key:
                return self._unexecuted_result(
                    action, PaymentActionOutcome.REJECTED, "action_id_conflict"
                )

            result = self._run(action, authorization)
            self._results_by_idempotency_key[action.idempotency_key] = (
                fingerprint,
                result,
            )
            self._idempotency_key_by_action_id[action.action_id] = (
                action.idempotency_key
            )
            return result.model_copy(deep=True)

    def _run(
        self,
        action: PaymentAction,
        authorization: PaymentActionAuthorization,
    ) -> PaymentActionResult:
        started_at = self._clock()
        attempts = 0
        for attempts in range(1, self._max_retries + 2):
            try:
                self._executor.execute(
                    action.model_copy(deep=True),
                    timeout_seconds=self._timeout_seconds,
                )
            except TimeoutError:
                if attempts <= self._max_retries:
                    continue
                return self._executed_result(
                    action,
                    authorization,
                    PaymentActionOutcome.TIMED_OUT,
                    "timeout",
                    attempts,
                    started_at,
                )
            except MockActionFailure as failure:
                if failure.retryable and attempts <= self._max_retries:
                    continue
                return self._executed_result(
                    action,
                    authorization,
                    PaymentActionOutcome.FAILED,
                    failure.failure_code,
                    attempts,
                    started_at,
                )

            return self._executed_result(
                action,
                authorization,
                PaymentActionOutcome.SUCCEEDED,
                None,
                attempts,
                started_at,
            )

        raise RuntimeError("mock action retry loop ended without a result")

    def _unexecuted_result(
        self,
        action: PaymentAction,
        outcome: PaymentActionOutcome,
        failure_code: str,
    ) -> PaymentActionResult:
        return PaymentActionResult(
            action=action,
            outcome=outcome,
            attempts=0,
            completed_at=self._clock(),
            failure_code=failure_code,
        )

    def _executed_result(
        self,
        action: PaymentAction,
        authorization: PaymentActionAuthorization,
        outcome: PaymentActionOutcome,
        failure_code: str | None,
        attempts: int,
        started_at: datetime,
    ) -> PaymentActionResult:
        status = (
            PaymentActionStatus.SUCCEEDED
            if outcome is PaymentActionOutcome.SUCCEEDED
            else PaymentActionStatus.FAILED
        )
        return PaymentActionResult(
            action=action.model_copy(update={"status": status}),
            outcome=outcome,
            attempts=attempts,
            started_at=started_at,
            completed_at=self._clock(),
            authorization_id=authorization.authorization_id,
            authorized_by=authorization.authorized_by,
            authorized_at=authorization.authorized_at,
            failure_code=failure_code,
        )


def _fingerprint(action: PaymentAction) -> str:
    request_data = action.model_dump(mode="json", exclude={"status"})
    return json.dumps(request_data, sort_keys=True, separators=(",", ":"))
