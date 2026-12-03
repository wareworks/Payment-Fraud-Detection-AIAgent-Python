"""Deterministic in-memory payment gateway simulation with no external access."""

import hashlib
import json
from collections import defaultdict, deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Lock

from fraud_detection.gateways.models import (
    GatewayOperation,
    GatewayOperationOutcome,
    GatewayPaymentStatus,
    PaymentGatewayRequest,
    PaymentGatewayResult,
)


@dataclass(slots=True)
class _PaymentState:
    transaction_id: str
    currency: str
    status: GatewayPaymentStatus
    authorized_amount_minor: int
    captured_amount_minor: int = 0
    refunded_amount_minor: int = 0
    status_before_hold: GatewayPaymentStatus | None = None


class MockPaymentGateway:
    """Simulate gateway outcomes and payment state using synthetic references.

    This adapter has no network client, credentials, or persistence. Scripted
    failures are consumed per operation type to make test scenarios repeatable.
    """

    def __init__(
        self,
        *,
        scripted_failures: Mapping[GatewayOperation, Sequence[str]] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = Lock()
        self._payments: dict[str, _PaymentState] = {}
        self._results_by_idempotency_key: dict[
            str, tuple[str, PaymentGatewayResult]
        ] = {}
        self._scripted_failures: dict[GatewayOperation, deque[str]] = defaultdict(
            deque
        )
        if scripted_failures is not None:
            for operation, failure_codes in scripted_failures.items():
                if not isinstance(operation, GatewayOperation):
                    raise TypeError("scripted failure keys must be GatewayOperation")
                if isinstance(failure_codes, (str, bytes)):
                    raise TypeError("scripted failure codes must be a sequence")
                for code in failure_codes:
                    if not isinstance(code, str) or not code.strip():
                        raise ValueError("scripted failure codes must not be empty")
                    self._scripted_failures[operation].append(code)

    def execute(self, request: PaymentGatewayRequest) -> PaymentGatewayResult:
        with self._lock:
            fingerprint = _fingerprint(request)
            prior = self._results_by_idempotency_key.get(request.idempotency_key)
            if prior is not None:
                prior_fingerprint, prior_result = prior
                if prior_fingerprint != fingerprint:
                    return self._result(
                        request,
                        GatewayOperationOutcome.REJECTED,
                        "idempotency_conflict",
                        None,
                    )
                return prior_result.model_copy(
                    update={"idempotent_replay": True},
                    deep=True,
                )

            state = self._payments.get(request.payment_id)
            if (
                state is not None
                and state.transaction_id != request.transaction_id
            ):
                return self._cache_result(
                    request,
                    fingerprint,
                    GatewayOperationOutcome.REJECTED,
                    "payment_identity_conflict",
                    None,
                )
            if request.operation is GatewayOperation.AUTHORIZE and (
                request.payment_method_ref is None
                or not request.payment_method_ref.startswith("mock_pm_")
                or len(request.payment_method_ref) <= len("mock_pm_")
            ):
                return self._cache_result(
                    request,
                    fingerprint,
                    GatewayOperationOutcome.REJECTED,
                    "mock_payment_method_required",
                    state,
                )

            rejection_code = self._transition_error(request, state)
            if rejection_code is not None:
                return self._cache_result(
                    request,
                    fingerprint,
                    GatewayOperationOutcome.REJECTED,
                    rejection_code,
                    state,
                )

            failure_codes = self._scripted_failures[request.operation]
            if failure_codes:
                failure_code = failure_codes.popleft()
                if request.operation is GatewayOperation.AUTHORIZE:
                    self._payments[request.payment_id] = _PaymentState(
                        transaction_id=request.transaction_id,
                        currency=request.currency,
                        status=GatewayPaymentStatus.FAILED,
                        authorized_amount_minor=0,
                    )
                return self._cache_result(
                    request,
                    fingerprint,
                    GatewayOperationOutcome.FAILED,
                    failure_code,
                    self._payments.get(request.payment_id),
                    has_gateway_reference=True,
                )

            updated_state = self._apply(request, state)
            self._payments[request.payment_id] = updated_state
            return self._cache_result(
                request,
                fingerprint,
                GatewayOperationOutcome.SUCCEEDED,
                None,
                self._payments[request.payment_id],
                has_gateway_reference=True,
            )

    def _transition_error(
        self,
        request: PaymentGatewayRequest,
        state: _PaymentState | None,
    ) -> str | None:
        if request.operation is GatewayOperation.AUTHORIZE:
            if state is not None:
                return "payment_already_exists"
            return None
        if state is None:
            return "payment_not_found"
        if request.currency != state.currency:
            return "currency_mismatch"

        if request.operation is GatewayOperation.CAPTURE:
            if state.status is not GatewayPaymentStatus.AUTHORIZED:
                return "invalid_payment_state"
            if request.amount_minor is not None and (
                request.amount_minor > state.authorized_amount_minor
            ):
                return "amount_exceeds_authorized"
        elif request.operation is GatewayOperation.HOLD:
            if state.status is not GatewayPaymentStatus.AUTHORIZED:
                return "invalid_payment_state"
        elif request.operation is GatewayOperation.RELEASE:
            if state.status is not GatewayPaymentStatus.HELD:
                return "invalid_payment_state"
        elif request.operation is GatewayOperation.BLOCK:
            if state.status not in {
                GatewayPaymentStatus.AUTHORIZED,
                GatewayPaymentStatus.HELD,
            }:
                return "invalid_payment_state"
        elif request.operation is GatewayOperation.REFUND:
            if state.status not in {
                GatewayPaymentStatus.CAPTURED,
                GatewayPaymentStatus.PARTIALLY_REFUNDED,
                GatewayPaymentStatus.REFUNDED,
            }:
                return "invalid_payment_state"
            refundable_amount = (
                state.captured_amount_minor - state.refunded_amount_minor
            )
            if (
                request.amount_minor is None
                or request.amount_minor > refundable_amount
            ):
                return "amount_exceeds_captured"
        elif request.operation is GatewayOperation.CHARGEBACK:
            if state.status not in {
                GatewayPaymentStatus.CAPTURED,
                GatewayPaymentStatus.PARTIALLY_REFUNDED,
                GatewayPaymentStatus.REFUNDED,
            }:
                return "invalid_payment_state"
        return None

    @staticmethod
    def _apply(
        request: PaymentGatewayRequest,
        state: _PaymentState | None,
    ) -> _PaymentState:
        operation = request.operation
        if operation is GatewayOperation.AUTHORIZE:
            if request.amount_minor is None:
                raise RuntimeError("validated authorization is missing an amount")
            return _PaymentState(
                transaction_id=request.transaction_id,
                currency=request.currency,
                status=GatewayPaymentStatus.AUTHORIZED,
                authorized_amount_minor=request.amount_minor,
            )
        elif state is None:
            raise RuntimeError("validated gateway operation has no payment state")
        elif operation is GatewayOperation.CAPTURE:
            if request.amount_minor is None:
                raise RuntimeError("validated capture is missing an amount")
            state.captured_amount_minor = request.amount_minor
            state.status = GatewayPaymentStatus.CAPTURED
        elif operation is GatewayOperation.HOLD:
            state.status_before_hold = state.status
            state.status = GatewayPaymentStatus.HELD
        elif operation is GatewayOperation.RELEASE:
            if state.status_before_hold is None:
                raise RuntimeError("held payment has no previous state")
            state.status = state.status_before_hold
            state.status_before_hold = None
        elif operation is GatewayOperation.BLOCK:
            state.status = GatewayPaymentStatus.BLOCKED
            state.status_before_hold = None
        elif operation is GatewayOperation.REFUND:
            if request.amount_minor is None:
                raise RuntimeError("validated refund is missing an amount")
            state.refunded_amount_minor += request.amount_minor
            state.status = (
                GatewayPaymentStatus.REFUNDED
                if state.refunded_amount_minor == state.captured_amount_minor
                else GatewayPaymentStatus.PARTIALLY_REFUNDED
            )
        elif operation is GatewayOperation.CHARGEBACK:
            state.status = GatewayPaymentStatus.CHARGEBACK

        return state

    def _cache_result(
        self,
        request: PaymentGatewayRequest,
        fingerprint: str,
        outcome: GatewayOperationOutcome,
        failure_code: str | None,
        state: _PaymentState | None,
        *,
        has_gateway_reference: bool = False,
    ) -> PaymentGatewayResult:
        result = self._result(
            request,
            outcome,
            failure_code,
            state,
            has_gateway_reference=has_gateway_reference,
        )
        self._results_by_idempotency_key[request.idempotency_key] = (
            fingerprint,
            result,
        )
        return result.model_copy(deep=True)

    def _result(
        self,
        request: PaymentGatewayRequest,
        outcome: GatewayOperationOutcome,
        failure_code: str | None,
        state: _PaymentState | None,
        *,
        has_gateway_reference: bool = False,
    ) -> PaymentGatewayResult:
        return PaymentGatewayResult(
            operation=request.operation,
            outcome=outcome,
            payment_id=request.payment_id,
            transaction_id=request.transaction_id,
            idempotency_key=request.idempotency_key,
            correlation_id=request.correlation_id,
            payment_status=state.status if state is not None else None,
            amount_minor=request.amount_minor,
            authorized_amount_minor=(
                state.authorized_amount_minor if state is not None else None
            ),
            captured_amount_minor=(
                state.captured_amount_minor if state is not None else None
            ),
            refunded_amount_minor=(
                state.refunded_amount_minor if state is not None else None
            ),
            gateway_reference=(
                _gateway_reference(request) if has_gateway_reference else None
            ),
            completed_at=self._clock(),
            failure_code=failure_code,
        )


def _fingerprint(request: PaymentGatewayRequest) -> str:
    request_data = request.model_dump(mode="json")
    canonical_request = json.dumps(
        request_data,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()


def _gateway_reference(request: PaymentGatewayRequest) -> str:
    reference_data = (
        f"{request.operation.value}:{request.payment_id}:"
        f"{request.idempotency_key}"
    )
    digest = hashlib.sha256(reference_data.encode("utf-8")).hexdigest()[:24]
    return f"mockgw_{digest}"
