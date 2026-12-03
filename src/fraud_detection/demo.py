"""Local synthetic-only web demo for the fraud analysis pipeline."""

import logging
import os
import random
import secrets
import threading
from collections import OrderedDict
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from fraud_detection.adapters.outbound.cases import InMemoryFraudCaseRepository
from fraud_detection.adapters.outbound.gateways import MockPaymentGateway
from fraud_detection.adapters.outbound.history import SqliteTransactionHistory
from fraud_detection.adapters.outbound.llm import (
    OllamaSettings,
    OllamaTransactionAdvisor,
)
from fraud_detection.adapters.outbound.notifications import MockNotificationProvider
from fraud_detection.api import ApiKeySettings, TenantApiKey, create_app
from fraud_detection.application import (
    AdvisoryFeatures,
    AdvisoryReasonCode,
    AdvisoryRecommendation,
    AdvisoryResult,
    AdvisoryStatus,
    AnalysisContext,
    FraudCaseService,
    TransactionAdvisoryService,
    disabled_advisory,
)
from fraud_detection.contracts.v1 import (
    AlertEvent,
    AlertSeverity,
    DecisionType,
    DeviceContext,
    FraudCase,
    FraudCaseCreateRequest,
    FraudDecision,
    IpContext,
    LocationContext,
    PaymentContext,
    RecommendedAction,
    RiskLevel,
    TransactionContext,
    TransactionRequest,
)
from fraud_detection.defaults import (
    DEFAULT_RULE_WEIGHTS,
    RULE_CATALOG,
    build_default_pipeline,
)
from fraud_detection.demo_storage import (
    DemoStorageError,
    DemoStore,
    EventProjectionResult,
    StoredAttempt,
    StoredEmailOutboxEntry,
    StoredEvent,
    StoredPayment,
)
from fraud_detection.demo_traffic import (
    DEMO_IP_INTELLIGENCE,
    FORM_CUSTOMERS,
    LABEL_TEXT,
    DemoSourceIp,
    RawPayment,
    TrafficLabel,
    generate_traffic,
    laptop_id,
    phone_id,
    seed_customer,
)
from fraud_detection.detection import DerivedSignals, signals_from_context
from fraud_detection.gateways import (
    GatewayOperation,
    GatewayOperationOutcome,
    PaymentGatewayRequest,
    PaymentGatewayResult,
)
from fraud_detection.notifications import (
    NotificationChannelConfig,
    NotificationConfig,
    NotificationDispatchResult,
    NotificationService,
)
from fraud_detection.policy import PolicyConfig

_DEMO_TENANT = "local-demo"
_DEMO_ACTOR = "local-demo-user"
_MAX_ADVISORY_JOBS = 64
_LOGGER = logging.getLogger(__name__)


class DemoScenario(StrEnum):
    BASELINE = "baseline"
    HIGH_AMOUNT = "high_amount"
    NEW_DEVICE_HIGH_VALUE = "new_device_high_value"
    LOCATION_SIGNAL = "location_signal"
    PROXY_SIGNAL = "proxy_signal"
    COMBINED_SIGNALS = "combined_signals"


class DemoScenarioRequest(BaseModel):
    """Accept only a named synthetic scenario, never caller payment data."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario: DemoScenario


class DemoPaymentMethod(StrEnum):
    MOCK_CARD = "mock_card"
    MOCK_BANK_TRANSFER = "mock_bank_transfer"


class DemoCustomerReference(StrEnum):
    CUSTOMER_001 = "demo-customer-001"
    CUSTOMER_002 = "demo-customer-002"
    CUSTOMER_003 = "synthetic-customer-003"


class DemoDevice(StrEnum):
    LAPTOP = "laptop"
    PHONE = "phone"
    UNSEEN = "unseen"


class DemoPaymentRequest(BaseModel):
    """Raw facts a host application would observe; no risk signals are accepted."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    amount: Decimal = Field(
        gt=Decimal("0"),
        le=Decimal("100000"),
        max_digits=8,
        decimal_places=2,
    )
    currency: Literal["USD", "EUR", "GBP", "INR"] = "USD"
    customer_reference: DemoCustomerReference
    payment_method: DemoPaymentMethod
    device: DemoDevice = DemoDevice.LAPTOP
    source_ip: DemoSourceIp = DemoSourceIp.HOME_US
    billing_country: Literal["US", "GB", "DE"] = "US"


class DemoScoreItem(BaseModel):
    rule_id: str
    name: str
    points: int
    reason: str


class DemoSimulationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    count: int = Field(default=20, ge=8, le=40)


class DemoSimulatedPayment(BaseModel):
    transaction_id: str
    customer_id: str
    amount_minor: int
    currency: str
    device_id: str
    source_ip: str
    billing_country: str
    truth: str
    truth_text: str
    group: int
    decision: DecisionType
    risk_score: int
    rule_ids: tuple[str, ...]
    payment_status: str
    flagged: bool


class DemoSimulationSummary(BaseModel):
    total: int
    normal_total: int
    normal_flagged: int
    fraud_patterns_total: int
    fraud_patterns_caught: int
    fraud_payments_total: int
    fraud_payments_flagged: int


class DemoSimulationResult(BaseModel):
    items: tuple[DemoSimulatedPayment, ...]
    summary: DemoSimulationSummary


class DemoPaymentView(BaseModel):
    payment_id: str
    transaction_id: str
    tenant_id: str
    region: str
    amount_minor: int
    currency: str
    decision: str
    payment_status: str
    updated_at: str


class DemoAttemptView(BaseModel):
    attempt_id: str
    attempt_number: int
    operation: str
    outcome: str
    payment_status: str | None
    amount_minor: int | None
    failure_code: str | None
    idempotency_key: str
    created_at: str


class DemoEventView(BaseModel):
    event_id: str
    event_type: str
    created_at: str
    payload: dict[str, object]
    projected: bool


class DemoEmailOutboxView(BaseModel):
    outbox_id: str
    recipient: str
    subject: str
    body: str
    status: str
    created_at: str


class DemoPersistenceView(BaseModel):
    status: str
    appended_count: int
    pending_count: int
    error_code: str | None
    database_file: str
    event_file: str


class DemoRunResult(BaseModel):
    scenario: DemoScenario | None
    decision: FraudDecision
    gateway_operations: tuple[PaymentGatewayResult, ...]
    case: FraudCase | None = None
    alert: NotificationDispatchResult | None = None
    payment: DemoPaymentView
    attempts: tuple[DemoAttemptView, ...]
    events: tuple[DemoEventView, ...]
    email_outbox: DemoEmailOutboxView
    persistence: DemoPersistenceView
    score_breakdown: tuple[DemoScoreItem, ...] = ()
    derived_signals: DerivedSignals | None = None
    source_ip: str | None = None


class DemoAdvisoryJobStatus(StrEnum):
    PENDING = "PENDING"
    AVAILABLE = "AVAILABLE"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    DISABLED = "DISABLED"


class DemoPolicyDecision(BaseModel):
    decision: DecisionType
    recommended_action: RecommendedAction
    risk_score: int
    risk_level: RiskLevel
    triggered_rule_ids: tuple[str, ...]


class DemoPaymentAction(BaseModel):
    operation: str
    payment_status: str


class DemoDecisionResponse(BaseModel):
    agent_recommendation: AdvisoryResult
    policy_decision: DemoPolicyDecision
    simulated_payment_action: DemoPaymentAction


class DemoAdvisoryJob(BaseModel):
    job_id: str
    status: DemoAdvisoryJobStatus
    result: AdvisoryResult | None
    policy_decision: DemoPolicyDecision
    simulated_payment_action: DemoPaymentAction
    model_features: AdvisoryFeatures | None = None
    submitted_to_advisor: bool = False
    response_json: str | None = None


class DemoPaymentSubmission(BaseModel):
    result: DemoRunResult
    transaction_request: TransactionRequest
    advisory_job: DemoAdvisoryJob


class DemoAdvisoryResult(BaseModel):
    scenario: DemoScenario
    deterministic_decision: DecisionType
    deterministic_recommendation: RecommendedAction
    risk_score: int
    advisory: AdvisoryResult


def _payment_view(payment: StoredPayment) -> DemoPaymentView:
    return DemoPaymentView(
        payment_id=payment.payment_id,
        transaction_id=payment.transaction_id,
        tenant_id=payment.tenant_id,
        region=payment.region,
        amount_minor=payment.amount_minor,
        currency=payment.currency,
        decision=payment.decision,
        payment_status=payment.payment_status,
        updated_at=payment.updated_at,
    )


def _attempt_view(attempt: StoredAttempt) -> DemoAttemptView:
    return DemoAttemptView(
        attempt_id=attempt.attempt_id,
        attempt_number=attempt.attempt_number,
        operation=attempt.operation,
        outcome=attempt.outcome,
        payment_status=attempt.payment_status,
        amount_minor=attempt.amount_minor,
        failure_code=attempt.failure_code,
        idempotency_key=attempt.idempotency_key,
        created_at=attempt.created_at,
    )


def _event_view(event: StoredEvent) -> DemoEventView:
    return DemoEventView(
        event_id=event.event_id,
        event_type=event.event_type,
        created_at=event.created_at,
        payload=event.payload,
        projected=event.projected,
    )


def _email_outbox_view(
    entry: StoredEmailOutboxEntry,
) -> DemoEmailOutboxView:
    return DemoEmailOutboxView(
        outbox_id=entry.outbox_id,
        recipient=entry.recipient,
        subject=entry.subject,
        body=entry.body,
        status=entry.status,
        created_at=entry.created_at,
    )


def _persistence_view(
    projection: EventProjectionResult,
    database_path: Path,
) -> DemoPersistenceView:
    return DemoPersistenceView(
        status=projection.status,
        appended_count=projection.appended_count,
        pending_count=projection.pending_count,
        error_code=projection.error_code,
        database_file=str(database_path),
        event_file=projection.event_file,
    )


class _DemoService:
    def __init__(
        self,
        data_directory: Path,
        advisory_service: TransactionAdvisoryService | None = None,
        automatic_advisory: bool = False,
    ) -> None:
        self.history = SqliteTransactionHistory(
            data_directory / "history.sqlite3"
        )
        self.pipeline = build_default_pipeline(
            history=self.history,
            ip_intelligence=DEMO_IP_INTELLIGENCE,
            tenant_id=_DEMO_TENANT,
        )
        for customer in FORM_CUSTOMERS:
            seed_customer(self.history, _DEMO_TENANT, customer)
        self.advisory_service = advisory_service
        self.automatic_advisory = automatic_advisory
        self._advisory_gate = threading.Lock()
        self._advisory_jobs_lock = threading.Lock()
        self._advisory_jobs: OrderedDict[str, DemoAdvisoryJob] = OrderedDict()
        self.gateway = MockPaymentGateway()
        self.store = DemoStore(data_directory)
        self.case_service = FraudCaseService(
            InMemoryFraudCaseRepository(),
            clock=lambda: datetime.now(UTC),
        )
        self.notifications = NotificationService(
            NotificationConfig(
                channels=(
                    NotificationChannelConfig(
                        channel_id="local-mock",
                        enabled=True,
                        event_types=("fraud.decision",),
                    ),
                )
            ),
            {"local-mock": MockNotificationProvider()},
        )

    def run(self, scenario: DemoScenario) -> DemoRunResult:
        sequence = self.store.next_sequence()
        result, _, _, _ = self._run_transaction(
            sequence=sequence,
            payment=_scenario_payment(scenario),
            scenario=scenario,
            source=scenario.value,
        )
        return result

    def submit_payment(
        self,
        payment_request: DemoPaymentRequest,
    ) -> tuple[DemoRunResult, FraudDecision, TransactionContext, TransactionRequest]:
        sequence = self.store.next_sequence()
        customer = payment_request.customer_reference.value
        device_id = {
            DemoDevice.LAPTOP: laptop_id(customer),
            DemoDevice.PHONE: phone_id(customer),
            DemoDevice.UNSEEN: f"unseen-device-{sequence:06d}",
        }[payment_request.device]
        return self._run_transaction(
            sequence=sequence,
            payment=RawPayment(
                customer_id=customer,
                amount_minor=int(payment_request.amount * 100),
                currency=payment_request.currency,
                payment_method=payment_request.payment_method.value,
                device_id=device_id,
                source_ip=payment_request.source_ip.value,
                billing_country=payment_request.billing_country,
            ),
            scenario=None,
            source="synthetic_payment_form",
        )

    def simulate(self, count: int) -> DemoSimulationResult:
        """Feed production-like traffic through the same pipeline, unlabeled."""
        payments = generate_traffic(random.Random(), count)
        items: list[DemoSimulatedPayment] = []
        for payment in payments:
            seed_customer(self.history, _DEMO_TENANT, payment.customer_id)
            sequence = self.store.next_sequence()
            result, decision, _, _ = self._run_transaction(
                sequence=sequence,
                payment=payment,
                scenario=None,
                source="traffic_simulator",
            )
            items.append(
                DemoSimulatedPayment(
                    transaction_id=decision.transaction_id,
                    customer_id=payment.customer_id,
                    amount_minor=payment.amount_minor,
                    currency=payment.currency,
                    device_id=payment.device_id,
                    source_ip=payment.source_ip,
                    billing_country=payment.billing_country,
                    truth=payment.label.value,
                    truth_text=LABEL_TEXT[payment.label],
                    group=payment.group,
                    decision=decision.decision,
                    risk_score=decision.risk_assessment.risk_score,
                    rule_ids=tuple(decision.risk_assessment.triggered_rule_ids),
                    payment_status=result.payment.payment_status,
                    flagged=decision.decision is not DecisionType.ALLOW,
                )
            )
        return DemoSimulationResult(
            items=tuple(items), summary=_simulation_summary(items)
        )

    def _run_transaction(
        self,
        *,
        sequence: int,
        payment: RawPayment,
        scenario: DemoScenario | None,
        source: str,
    ) -> tuple[DemoRunResult, FraudDecision, TransactionContext, TransactionRequest]:
        transaction_id = f"demo-txn-{sequence:06d}"
        payment_id = f"demo-payment-{sequence:06d}"
        amount_minor = payment.amount_minor
        currency = payment.currency
        transaction_request = TransactionRequest(
            tenant_id=_DEMO_TENANT,
            transaction_id=transaction_id,
            customer_id=payment.customer_id,
            amount_minor=amount_minor,
            currency=currency,
            timestamp=datetime.now(UTC),
            context=_raw_context(payment, payment_id),
        )
        correlation_id = f"demo-correlation-{sequence:06d}"
        outcome = self.pipeline.analyze_detailed(
            transaction_request,
            analysis_context=AnalysisContext(
                tenant_id=_DEMO_TENANT,
                actor=_DEMO_ACTOR,
                correlation_id=correlation_id,
                request_id=transaction_id,
            ),
        )
        decision = outcome.decision
        context = outcome.request.context
        signals = signals_from_context(context)
        region = (
            f"ip-{signals.ip_country}"
            if signals is not None and signals.ip_country
            else "ip-unknown"
        )
        gateway_operations = self._simulate_gateway(
            transaction_id=transaction_id,
            payment_id=payment_id,
            amount_minor=amount_minor,
            currency=currency,
            correlation_id=correlation_id,
            decision=decision,
        )

        payment_status = (
            gateway_operations[-1].payment_status.value
            if gateway_operations[-1].payment_status is not None
            else "FAILED"
        )
        notification_subject = f"Demo payment {payment_id}: {payment_status}"
        notification_body = (
            f"Synthetic payment {payment_id} for transaction {transaction_id} "
            f"has status {payment_status} in {region}."
        )
        self.store.record_payment(
            payment_id=payment_id,
            transaction_id=transaction_id,
            tenant_id=_DEMO_TENANT,
            region=region,
            amount_minor=amount_minor,
            currency=currency,
            decision=decision.decision.value,
            gateway_operations=gateway_operations,
            notification_status="QUEUED",
            notification_subject=notification_subject,
            notification_body=notification_body,
        )

        case: FraudCase | None = None
        alert: NotificationDispatchResult | None = None
        if decision.decision is not DecisionType.ALLOW:
            case_result = self.case_service.create_case(
                FraudCaseCreateRequest(
                    transaction_id=transaction_id,
                    risk_assessment=decision.risk_assessment,
                    decision=decision.decision,
                    evidence=[
                        {
                            "source": source,
                            "triggered_rule_ids": (
                                decision.risk_assessment.triggered_rule_ids
                            ),
                            "reasons": decision.risk_assessment.reasons,
                        }
                    ],
                ),
                tenant_id=_DEMO_TENANT,
                actor=_DEMO_ACTOR,
                idempotency_key=transaction_id,
                request_id=transaction_id,
                correlation_id=correlation_id,
            )
            case = case_result.case
            if case is None:
                raise RuntimeError("demo case service returned no case")
            alert = self.notifications.dispatch(
                AlertEvent(
                    alert_id=f"demo-alert-{transaction_id}",
                    event_type="fraud.decision",
                    severity=_alert_severity(decision),
                    tenant_id=_DEMO_TENANT,
                    transaction_id=transaction_id,
                    case_id=case.case_id,
                    title=f"Synthetic payment decision: {decision.decision.value}",
                    message="; ".join(decision.risk_assessment.reasons),
                    created_at=datetime.now(UTC),
                    correlation_id=correlation_id,
                    metadata={
                        "source": source,
                        "triggered_rule_ids": (
                            decision.risk_assessment.triggered_rule_ids
                        ),
                    },
                )
            )
        projection = self.store.project_pending_events()
        stored_payment = self.store.get_payment(transaction_id)

        result = DemoRunResult(
            scenario=scenario,
            decision=decision,
            gateway_operations=gateway_operations,
            case=case,
            alert=alert,
            payment=_payment_view(stored_payment),
            attempts=tuple(
                _attempt_view(attempt) for attempt in stored_payment.attempts
            ),
            events=tuple(_event_view(event) for event in stored_payment.events),
            email_outbox=_email_outbox_view(stored_payment.email_outbox),
            persistence=_persistence_view(
                projection,
                self.store.database_path,
            ),
            score_breakdown=_score_breakdown(decision),
            derived_signals=signals,
            source_ip=payment.source_ip,
        )
        return result, decision, context, transaction_request

    def start_advisory_job(
        self,
        decision: FraudDecision,
        context: TransactionContext,
        payment_result: DemoRunResult,
    ) -> DemoAdvisoryJob:
        job_id = secrets.token_urlsafe(18)
        policy_decision = DemoPolicyDecision(
            decision=decision.decision,
            recommended_action=decision.recommended_action,
            risk_score=decision.risk_assessment.risk_score,
            risk_level=decision.risk_assessment.risk_level,
            triggered_rule_ids=tuple(decision.risk_assessment.triggered_rule_ids),
        )
        simulated_payment_action = DemoPaymentAction(
            operation=payment_result.gateway_operations[-1].operation.value,
            payment_status=payment_result.payment.payment_status,
        )
        model_features = (
            self.advisory_service.features_for(decision, context)
            if self.advisory_service is not None
            else None
        )
        if not self.automatic_advisory or self.advisory_service is None:
            result = disabled_advisory(decision)
            job = DemoAdvisoryJob(
                job_id=job_id,
                status=DemoAdvisoryJobStatus.DISABLED,
                result=result,
                policy_decision=policy_decision,
                simulated_payment_action=simulated_payment_action,
                model_features=model_features,
                response_json=_advisory_response_json(
                    result,
                    policy_decision,
                    simulated_payment_action,
                ),
            )
            self._store_advisory_job(job)
            return job

        if not self._advisory_gate.acquire(blocking=False):
            job = self._manual_review_job(
                job_id,
                decision,
                "Another local advisory is still running. Human review is required.",
                model_features,
                policy_decision,
                simulated_payment_action,
            )
            self._store_advisory_job(job)
            return job

        job = DemoAdvisoryJob(
            job_id=job_id,
            status=DemoAdvisoryJobStatus.PENDING,
            result=None,
            policy_decision=policy_decision,
            simulated_payment_action=simulated_payment_action,
            model_features=model_features,
            submitted_to_advisor=True,
        )
        self._store_advisory_job(job)
        try:
            worker = threading.Thread(
                target=self._complete_advisory_job,
                args=(
                    job_id,
                    decision,
                    model_features,
                    policy_decision,
                    simulated_payment_action,
                ),
                name=f"demo-advisory-{job_id[:8]}",
                daemon=True,
            )
            worker.start()
        except RuntimeError:
            self._advisory_gate.release()
            _LOGGER.exception("Could not start local advisory job")
            job = self._manual_review_job(
                job_id,
                decision,
                "The local advisory could not start. Human review is required.",
                model_features,
                policy_decision,
                simulated_payment_action,
            )
            self._store_advisory_job(job)
        return job

    def get_advisory_job(self, job_id: str) -> DemoAdvisoryJob | None:
        with self._advisory_jobs_lock:
            return self._advisory_jobs.get(job_id)

    def _complete_advisory_job(
        self,
        job_id: str,
        decision: FraudDecision,
        model_features: AdvisoryFeatures | None,
        policy_decision: DemoPolicyDecision,
        simulated_payment_action: DemoPaymentAction,
    ) -> None:
        try:
            if self.advisory_service is None or model_features is None:
                result = disabled_advisory(decision)
            else:
                result = self.advisory_service.advise_with_features(
                    decision,
                    model_features,
                )
        except Exception:
            _LOGGER.exception("Unexpected local advisory job failure")
            result = _manual_review_result(
                decision,
                "The local advisory failed. Human review is required; "
                "deterministic payment policy remains authoritative."
            )
        finally:
            self._advisory_gate.release()
        job = DemoAdvisoryJob(
            job_id=job_id,
            status=DemoAdvisoryJobStatus(result.status.value),
            result=result,
            policy_decision=policy_decision,
            simulated_payment_action=simulated_payment_action,
            model_features=model_features,
            submitted_to_advisor=True,
            response_json=_advisory_response_json(
                result,
                policy_decision,
                simulated_payment_action,
            ),
        )
        self._store_advisory_job(job)

    def _store_advisory_job(self, job: DemoAdvisoryJob) -> None:
        with self._advisory_jobs_lock:
            if len(self._advisory_jobs) >= _MAX_ADVISORY_JOBS:
                removable_id = next(
                    (
                        existing_id
                        for existing_id, existing_job in self._advisory_jobs.items()
                        if existing_job.status is not DemoAdvisoryJobStatus.PENDING
                    ),
                    None,
                )
                if removable_id is not None:
                    del self._advisory_jobs[removable_id]
            self._advisory_jobs[job.job_id] = job

    @staticmethod
    def _manual_review_job(
        job_id: str,
        decision: FraudDecision,
        explanation: str,
        model_features: AdvisoryFeatures | None,
        policy_decision: DemoPolicyDecision,
        simulated_payment_action: DemoPaymentAction,
    ) -> DemoAdvisoryJob:
        result = _manual_review_result(decision, explanation)
        return DemoAdvisoryJob(
            job_id=job_id,
            status=DemoAdvisoryJobStatus.MANUAL_REVIEW,
            result=result,
            policy_decision=policy_decision,
            simulated_payment_action=simulated_payment_action,
            model_features=model_features,
            response_json=_advisory_response_json(
                result,
                policy_decision,
                simulated_payment_action,
            ),
        )

    def run_advisory(self, scenario: DemoScenario) -> DemoAdvisoryResult:
        payment = _scenario_payment(scenario)
        transaction_id = f"demo-advisory-{scenario.value}-{secrets.token_hex(4)}"
        outcome = self.pipeline.analyze_detailed(
            TransactionRequest(
                tenant_id=_DEMO_TENANT,
                transaction_id=transaction_id,
                customer_id=payment.customer_id,
                amount_minor=payment.amount_minor,
                currency=payment.currency,
                timestamp=datetime.now(UTC),
                context=_raw_context(payment, f"advisory-{scenario.value}"),
            ),
            analysis_context=AnalysisContext(
                tenant_id=_DEMO_TENANT,
                actor=_DEMO_ACTOR,
                correlation_id=transaction_id,
                request_id=transaction_id,
            ),
        )
        decision = outcome.decision
        context = outcome.request.context
        advisory = (
            self.advisory_service.advise(decision, context)
            if self.advisory_service is not None
            else disabled_advisory(decision)
        )
        return DemoAdvisoryResult(
            scenario=scenario,
            deterministic_decision=decision.decision,
            deterministic_recommendation=decision.recommended_action,
            risk_score=decision.risk_assessment.risk_score,
            advisory=advisory,
        )

    def retry_projection(self) -> DemoPersistenceView:
        return _persistence_view(
            self.store.project_pending_events(),
            self.store.database_path,
        )

    def close(self) -> None:
        self.store.close()
        self.history.close()

    def _simulate_gateway(
        self,
        *,
        transaction_id: str,
        payment_id: str,
        amount_minor: int,
        currency: str,
        correlation_id: str,
        decision: FraudDecision,
    ) -> tuple[PaymentGatewayResult, ...]:
        common = {
            "payment_id": payment_id,
            "transaction_id": transaction_id,
            "currency": currency,
            "correlation_id": correlation_id,
        }
        authorization = self.gateway.execute(
            PaymentGatewayRequest(
                operation=GatewayOperation.AUTHORIZE,
                idempotency_key=f"{transaction_id}:authorize",
                amount_minor=amount_minor,
                payment_method_ref=f"mock_pm_{transaction_id}",
                **common,
            )
        )
        results = [authorization]
        if authorization.outcome is not GatewayOperationOutcome.SUCCEEDED:
            return tuple(results)

        if decision.decision is DecisionType.ALLOW:
            operation = GatewayOperation.CAPTURE
            amount = amount_minor
        elif decision.decision in {DecisionType.REVIEW, DecisionType.HOLD}:
            operation = GatewayOperation.HOLD
            amount = None
        else:
            operation = GatewayOperation.BLOCK
            amount = None
        results.append(
            self.gateway.execute(
                PaymentGatewayRequest(
                    operation=operation,
                    idempotency_key=f"{transaction_id}:{operation.value.lower()}",
                    amount_minor=amount,
                    **common,
                )
            )
        )
        return tuple(results)


_DEMO_HTML = """<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#f5f7fb">
    <title>Synthetic payment review | Fraud demo</title>
    <style>
      :root {
        color-scheme: light;
        font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont,
          "Segoe UI", sans-serif;
        color: #172033;
        background: #f5f7fb;
      }
      * { box-sizing: border-box; }
      body { margin: 0; min-width: 320px; background: #f5f7fb; line-height: 1.5; }
      button, input, select { font: inherit; }
      .shell { max-width: 1160px; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
      .masthead { display: flex; justify-content: space-between; gap: 1rem; }
      .eyebrow {
        color: #58647a; font-size: .75rem; font-weight: 750;
        letter-spacing: .12em; text-transform: uppercase;
      }
      h1 {
        margin: .35rem 0; font-size: clamp(1.8rem, 3vw, 2.5rem);
        letter-spacing: -.04em;
      }
      h2 { margin: 0 0 1.1rem; font-size: 1.05rem; }
      p { margin: .4rem 0; color: #566176; }
      .masthead p { max-width: 690px; }
      .local-tag {
        align-self: flex-start; border: 1px solid #b8e3d0; border-radius: 999px;
        padding: .35rem .7rem; color: #176b48; background: #e9f8f0;
        font-size: .75rem; font-weight: 700; white-space: nowrap;
      }
      .notice {
        margin: 1.5rem 0; border: 1px solid #f0d28b; border-radius: 12px;
        padding: .8rem 1rem; background: #fff8e6; color: #644b12;
      }
      .notice strong { color: #473506; }
      .layout {
        display: grid; grid-template-columns: minmax(290px, .82fr)
          minmax(0, 1.18fr); gap: 1.25rem;
      }
      .card {
        border: 1px solid #e1e6ef; border-radius: 16px; padding: 1.25rem;
        background: #fff; box-shadow: 0 5px 22px #1720330b;
      }
      .form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: .9rem; }
      .field { display: flex; flex-direction: column; gap: .35rem; }
      .field-wide { grid-column: 1 / -1; }
      label { color: #28354c; font-size: .87rem; font-weight: 650; }
      input, select {
        width: 100%; min-height: 44px; border: 1px solid #cbd3df; border-radius: 9px;
        padding: .62rem .7rem; color: #172033; background: #fff;
      }
      input:focus, select:focus, button:focus-visible {
        outline: 3px solid #80aaff; outline-offset: 2px;
      }
      .hint { color: #68758a; font-size: .78rem; }
      .checks { display: grid; gap: .7rem; margin: 1rem 0; }
      .check {
        display: flex; align-items: flex-start; gap: .65rem; padding: .72rem;
        border: 1px solid #e1e6ef; border-radius: 10px; background: #fbfcfe;
      }
      .check input { width: 18px; min-height: 18px; margin: .12rem 0 0; }
      .check label { font-weight: 600; }
      .check span {
        display: block; color: #68758a; font-size: .78rem; font-weight: 400;
      }
      .primary {
        width: 100%; min-height: 48px; border: 0; border-radius: 10px;
        padding: .7rem 1rem; color: #fff; background: #2457c5;
        font-weight: 750; cursor: pointer;
      }
      .primary:hover { background: #1d49a8; }
      button:disabled { cursor: wait; opacity: .65; }
      .form-status { min-height: 1.5rem; margin-top: .55rem; font-size: .86rem; }
      .result-empty {
        display: grid; min-height: 340px; align-content: center; justify-items: center;
        padding: 2rem; text-align: center;
      }
      .empty-icon {
        display: grid; width: 54px; height: 54px; place-items: center;
        margin-bottom: .8rem; border-radius: 16px; color: #2457c5;
        background: #edf3ff; font-size: 1.5rem; font-weight: 800;
      }
      .result-content[hidden] { display: none; }
      .decision {
        display: flex; align-items: center; justify-content: space-between; gap: 1rem;
        border: 1px solid #d8e2f5; border-radius: 12px; padding: 1rem;
        background: #f5f8ff;
      }
      .decision h3 { margin: .1rem 0; font-size: 1.15rem; }
      .decision p { margin: .1rem 0; font-size: .86rem; }
      .score {
        display: grid; min-width: 68px; min-height: 68px; place-items: center;
        border: 5px solid #d5e0f5; border-radius: 50%; color: #243b67;
        font-size: 1.1rem; font-weight: 800;
      }
      .metrics {
        display: grid; grid-template-columns: repeat(3, 1fr); gap: .65rem;
        margin: .85rem 0;
      }
      .metric {
        min-width: 0; border: 1px solid #e5e9f0; border-radius: 10px;
        padding: .7rem;
      }
      .metric span { display: block; overflow-wrap: anywhere; }
      .metric-label { color: #68758a; font-size: .72rem; }
      .metric-value {
        margin-top: .2rem; color: #202c41; font-size: .88rem;
        font-weight: 700;
      }
      .section { margin-top: 1.2rem; }
      .section h3 { margin: 0 0 .45rem; font-size: .9rem; }
      .reason-list, .timeline, .event-list { margin: 0; padding-left: 1.15rem; }
      .reason-list li, .timeline li, .event-list li {
        margin: .35rem 0; color: #344158; font-size: .84rem;
      }
      .panel {
        margin-top: 1rem; border: 1px solid #dfe5ef; border-radius: 12px;
        padding: .9rem; background: #fbfcfe;
      }
      .panel-head {
        display: flex; align-items: center; justify-content: space-between;
        gap: .7rem;
      }
      .panel-head h3 { margin: 0; font-size: .9rem; }
      .badge {
        display: inline-flex; border-radius: 999px; padding: .24rem .55rem;
        color: #42516a; background: #edf0f5; font-size: .7rem; font-weight: 750;
      }
      .badge-pending { color: #805500; background: #fff0c2; }
      .badge-good { color: #176b48; background: #e4f6ed; }
      .badge-review { color: #805500; background: #fff0c2; }
      .panel p { margin-top: .55rem; font-size: .84rem; }
      .panel .small { color: #68758a; font-size: .75rem; }
      details {
        margin-top: .9rem; border: 1px solid #e1e6ef; border-radius: 10px;
        padding: .75rem; background: #fbfcfe;
      }
      summary { color: #28354c; font-size: .86rem; font-weight: 700; cursor: pointer; }
      .signal-table { width: 100%; margin-top: .7rem; border-collapse: collapse; }
      .signal-table th, .signal-table td {
        padding: .45rem; border-bottom: 1px solid #e5e9f0;
        text-align: left; vertical-align: top; font-size: .76rem;
      }
      .signal-table th { color: #58647a; }
      .payload-note { margin: .55rem 0; color: #68758a; font-size: .76rem; }
      .payload-code {
        max-height: 340px; overflow: auto; margin: .6rem 0 0;
        border-radius: 8px; padding: .8rem; color: #e8eefb;
        background: #172033; font: .76rem/1.5 ui-monospace, SFMono-Regular,
          Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere;
      }
      .secondary {
        border: 1px solid #cbd3df; border-radius: 8px; padding: .45rem .7rem;
        color: #344158; background: #fff; font-size: .8rem; cursor: pointer;
      }
      .secondary[hidden] { display: none; }
      .spinner {
        display: inline-block; width: 12px; height: 12px; margin-right: .4rem;
        border: 2px solid #e4c96e; border-top-color: #9b6b00; border-radius: 50%;
        animation: spin .8s linear infinite; vertical-align: -2px;
      }
      @keyframes spin { to { transform: rotate(360deg); } }
      .preset-row {
        display: flex; flex-wrap: wrap; align-items: center; gap: .45rem;
        margin: 0 0 1rem;
      }
      .preset-row .hint { margin-right: .2rem; }
      .how { margin: 0 0 1.25rem; }
      .how h3 { margin: .9rem 0 .3rem; font-size: .88rem; }
      .how ol { margin: .3rem 0; padding-left: 1.2rem; color: #344158;
        font-size: .84rem; }
      .monitor { margin-top: 1.25rem; }
      .sim-controls { display: flex; flex-wrap: wrap; align-items: center;
        gap: .6rem; margin: .8rem 0; }
      .sim-controls select { width: auto; min-width: 90px; }
      .sim-controls .primary { width: auto; min-width: 190px; }
      .table-wrap { overflow-x: auto; }
      .sim-table td, .sim-table th { white-space: nowrap; }
      .sim-table tr.flag td { background: #fff6e0; }
      .sim-table tr.block td { background: #fde8e8; }
      .tag { display: inline-block; border-radius: 999px; padding: .1rem .5rem;
        font-size: .7rem; font-weight: 750; background: #edf0f5; color: #42516a; }
      .tag-ALLOW { background: #e4f6ed; color: #176b48; }
      .tag-REVIEW, .tag-HOLD { background: #fff0c2; color: #805500; }
      .tag-BLOCK { background: #fbdada; color: #8a1c1c; }
      .num { text-align: right; font-variant-numeric: tabular-nums; }
      .footnote { margin-top: 1.4rem; color: #68758a; font-size: .78rem; }
      @media (max-width: 760px) {
        .shell { padding: 1.3rem .9rem 2.5rem; }
        .layout { grid-template-columns: 1fr; }
        .result-empty { min-height: 210px; }
      }
      @media (max-width: 460px) {
        .masthead { flex-direction: column; }
        .form-grid { grid-template-columns: 1fr; }
        .field-wide { grid-column: auto; }
        .metrics { grid-template-columns: 1fr 1fr; }
        .card { padding: 1rem; }
      }
      @media (prefers-reduced-motion: reduce) {
        *, *::before, *::after { animation-duration: .01ms !important; }
      }
    </style>
  </head>
  <body>
    <div class="shell">
      <header class="masthead">
        <div>
          <div class="eyebrow">Fraud detection agent · local demo</div>
          <h1>Watch the agent spot fraud on its own</h1>
          <p>Send a payment the way a shop would: amount, customer, device and IP
            address. The agent works out the risk signals itself from the
            customer's history and the network it sees, scores the payment, and
            explains why.</p>
        </div>
        <span class="local-tag">LOCAL · MOCK ONLY</span>
      </header>
      <p class="notice"><strong>Safety boundary:</strong> use only invented demo values.
        This form has no card number, CVV, bank credential, live token, or real payment
        integration. The LLM only advises; deterministic policy controls the
        mock outcome.</p>
      <details class="card how" open>
        <summary>How the agent detects fraud</summary>
        <h3>1. It receives only raw facts</h3>
        <p>Customer, amount, currency, device id, IP address and billing country.
          No risk flags are sent, and any flag a caller does send is ignored.</p>
        <h3>2. It works out the signals</h3>
        <ol>
          <li>Looks the IP up: country, VPN, proxy.</li>
          <li>Compares the device with devices the customer used in approved
            payments.</li>
          <li>Counts the customer's recent attempts.</li>
          <li>Compares the amount with the customer's own average.</li>
        </ol>
        <h3>3. Rules add points, policy decides</h3>
        <!--RULES_TABLE-->
        <p class="payload-note">Only approved payments build trust. A blocked or held
          payment never makes its device or amount look normal later. The local LLM
          adds a separate opinion and cannot change the outcome.</p>
      </details>
      <main class="layout">
        <section class="card" aria-labelledby="form-title">
          <h2 id="form-title">Payment details</h2>
          <div class="preset-row" role="group" aria-label="Example payments">
            <span class="hint">Try an example:</span>
            <button class="secondary" type="button" data-preset="normal">
              Normal purchase</button>
            <button class="secondary" type="button" data-preset="large">
              Unusually large</button>
            <button class="secondary" type="button" data-preset="takeover">
              Account takeover</button>
            <button class="secondary" type="button" data-preset="foreign">
              High-risk country</button>
            <button class="secondary" type="button" data-preset="proxy">
              Proxy IP</button>
          </div>
          <form id="payment-form">
            <div class="form-grid">
              <div class="field">
                <label for="amount">Amount</label>
                <input id="amount" name="amount" type="number" min="0.01" max="100000"
                  step="0.01" value="85.00" required>
                <span class="hint">Compared with this customer's own history.</span>
              </div>
              <div class="field">
                <label for="currency">Currency</label>
                <select id="currency" name="currency">
                  <option value="USD">USD</option>
                  <option value="EUR">EUR</option>
                  <option value="GBP">GBP</option>
                  <option value="INR">INR</option>
                </select>
                <span class="hint">History averages are kept per currency.</span>
              </div>
              <div class="field field-wide">
                <label for="customer-reference">Customer</label>
                <select id="customer-reference" name="customer_reference">
                  <option value="demo-customer-001">Demo customer 001</option>
                  <option value="demo-customer-002">Demo customer 002</option>
                  <option value="synthetic-customer-003">Synthetic customer 003</option>
                </select>
                <span class="hint">Each starts with six approved past payments
                  (about USD 77 on average) on a usual laptop and phone.</span>
              </div>
              <div class="field">
                <label for="payment-method">Payment method</label>
                <select id="payment-method" name="payment_method">
                  <option value="mock_card">Simulated card</option>
                  <option value="mock_bank_transfer">Simulated bank transfer</option>
                </select>
              </div>
              <div class="field">
                <label for="billing-country">Billing country</label>
                <select id="billing-country" name="billing_country">
                  <option value="US">US</option>
                  <option value="GB">GB</option>
                  <option value="DE">DE</option>
                </select>
              </div>
              <div class="field field-wide">
                <label for="device">Device used</label>
                <select id="device" name="device">
                  <option value="laptop">Customer's usual laptop</option>
                  <option value="phone">Customer's usual phone</option>
                  <option value="unseen">A device never seen before</option>
                </select>
                <span class="hint">Sent as a device id. The agent decides whether it
                  is new.</span>
              </div>
              <div class="field field-wide">
                <label for="source-ip">Source IP address</label>
                <select id="source-ip" name="source_ip">
                  <option value="198.51.100.20">198.51.100.20</option>
                  <option value="203.0.113.9">203.0.113.9</option>
                  <option value="192.0.2.50">192.0.2.50</option>
                  <option value="192.0.2.140">192.0.2.140</option>
                  <option value="192.0.2.200">192.0.2.200</option>
                </select>
                <span class="hint">Reserved documentation addresses. The agent looks
                  up the country and any VPN or proxy itself.</span>
              </div>
            </div>
            <button id="submit-button" class="primary" type="submit">
              Analyze &amp; simulate payment
            </button>
            <p id="form-status" class="form-status" role="status" aria-live="polite">
              No payment has been submitted.
            </p>
          </form>
        </section>
        <section class="card" aria-labelledby="result-title">
          <h2 id="result-title">Payment review</h2>
          <div id="empty-state" class="result-empty">
            <span class="empty-icon" aria-hidden="true">$</span>
            <strong>Results will appear here</strong>
            <p>Submit the synthetic form to run risk analysis and see the mock payment
              timeline.</p>
          </div>
          <div id="result-content" class="result-content" hidden>
            <div id="decision-card" class="decision">
              <div>
                <div class="eyebrow">Deterministic decision</div>
                <h3 id="decision-title"></h3>
                <p id="decision-subtitle"></p>
                <p>Matched rules: <strong id="rule-ids">none</strong></p>
              </div>
              <div id="risk-score" class="score" aria-label="Risk score"></div>
            </div>
            <div class="metrics">
              <div class="metric"><span class="metric-label">Mock payment</span>
                <span id="payment-status" class="metric-value"></span></div>
              <div class="metric"><span class="metric-label">Amount</span>
                <span id="payment-amount" class="metric-value"></span></div>
              <div class="metric"><span class="metric-label">Source network</span>
                <span id="payment-region" class="metric-value"></span></div>
            </div>
            <section class="section">
              <h3>Why this decision? Score breakdown</h3>
              <table class="signal-table">
                <thead><tr><th>Rule</th><th>What the agent found</th>
                  <th class="num">Points</th></tr></thead>
                <tbody id="breakdown"></tbody>
                <tfoot><tr><td colspan="2"><strong>Total (capped at 100)</strong></td>
                  <td id="breakdown-total" class="num"></td></tr></tfoot>
              </table>
              <p id="band-note" class="payload-note"></p>
              <ul id="reasons" class="reason-list" hidden></ul>
            </section>
            <section class="section">
              <h3>What the agent worked out by itself</h3>
              <ul id="observed" class="reason-list"></ul>
            </section>
            <section class="panel" aria-labelledby="advisory-title">
              <div class="panel-head">
                <h3 id="advisory-title">Local LLM advisory</h3>
                <span id="advisory-badge" class="badge badge-pending">Starting</span>
              </div>
              <p id="advisory-message" role="status" aria-live="polite">
                Advisory status will appear after analysis.
              </p>
              <p class="payload-note">Model suggestion is not the final payment
                decision. Deterministic policy and the mock gateway control the
                payment status shown above.</p>
              <p id="advisory-model" class="small"></p>
              <details>
                <summary>Inspect agent, policy, and mock-action JSON</summary>
                <p id="advisory-response-status" class="payload-note">
                  No completed advisory response yet.
                </p>
                <button class="secondary" type="button" disabled
                  data-copy-target="advisory-response-json">Copy JSON</button>
                <pre class="payload-code">
                  <code id="advisory-response-json"></code>
                </pre>
              </details>
            </section>
            <details>
              <summary>Inspect v1 transaction request JSON</summary>
              <p class="payload-note">Body shape for
                <code>/api/v1/fraud/analyze</code>. This demo passes the same
                versioned request object directly to its local analysis pipeline;
                it does not make an extra HTTP request. Authentication secrets
                are never included.</p>
              <button class="secondary" type="button"
                data-copy-target="transaction-request-json">Copy JSON</button>
              <pre class="payload-code">
                <code id="transaction-request-json"></code>
              </pre>
            </details>
            <details>
              <summary>Inspect minimized Ollama input JSON</summary>
              <p id="model-payload-status" class="payload-note"></p>
              <p class="payload-note">This is the JSON content in the model's
                user message. A fixed system instruction and output schema are
                separate; no tools are supplied.</p>
              <button class="secondary" type="button"
                data-copy-target="model-feature-json">Copy JSON</button>
              <pre class="payload-code"><code id="model-feature-json"></code></pre>
            </details>
            <section class="section">
              <h3>Mock payment timeline</h3>
              <ol id="attempts" class="timeline"></ol>
            </section>
            <section class="section">
              <h3>Event history</h3>
              <ul id="events" class="event-list"></ul>
            </section>
            <div class="metrics">
              <div class="metric"><span class="metric-label">Case / alert</span>
                <span id="case-alert" class="metric-value"></span></div>
              <div class="metric"><span class="metric-label">Local email outbox</span>
                <span id="email-status" class="metric-value"></span></div>
              <div class="metric"><span class="metric-label">Event file</span>
                <span id="projection-status" class="metric-value"></span></div>
            </div>
            <button id="retry-projection" class="secondary" type="button" hidden>
              Retry event-file update
            </button>
          </div>
        </section>
      </main>
      <section class="card monitor" aria-labelledby="monitor-title">
        <h2 id="monitor-title">Production traffic simulator</h2>
        <p>Sends a mix of normal customer payments and hidden fraud patterns (card
          testing, account takeover, unusually large purchase, payment from a
          high-risk country) through the same pipeline. Each payment carries only raw
          facts: no risk signals and no labels. The Hidden truth column is known to
          the simulator only and is used to score the agent afterwards.</p>
        <div class="sim-controls">
          <label for="sim-count">Payments</label>
          <select id="sim-count">
            <option value="12">12</option>
            <option value="20" selected>20</option>
            <option value="30">30</option>
            <option value="40">40</option>
          </select>
          <button id="sim-button" class="primary" type="button">
            Run simulation</button>
        </div>
        <p id="sim-status" class="form-status" role="status" aria-live="polite"></p>
        <div id="sim-summary" class="metrics" hidden>
          <div class="metric"><span class="metric-label">Fraud patterns caught</span>
            <span id="sim-patterns" class="metric-value"></span></div>
          <div class="metric"><span class="metric-label">Fraud payments flagged</span>
            <span id="sim-fraud" class="metric-value"></span></div>
          <div class="metric"><span class="metric-label">Normal wrongly flagged</span>
            <span id="sim-normal" class="metric-value"></span></div>
        </div>
        <div class="table-wrap">
          <table id="sim-table" class="signal-table sim-table" hidden>
            <thead><tr><th>Customer</th><th class="num">Amount</th><th>Device</th>
              <th>IP</th><th>Hidden truth</th><th>Agent decision</th>
              <th class="num">Score</th><th>Rules</th></tr></thead>
            <tbody id="sim-body"></tbody>
          </table>
        </div>
      </section>
      <p class="footnote">All customers, devices, IP addresses and payment
        operations are synthetic. Email is queued locally and never sent. The LLM gets
        minimized risk features only and cannot approve, capture, or block a
        payment.</p>
    </div>
    <script>
      const byId = (id) => document.getElementById(id);
      const form = byId("payment-form");
      const submitButton = byId("submit-button");
      const retryButton = byId("retry-projection");
      let activeResult = null;
      const presets = {
        normal: {amount: "85.00", device: "laptop", source_ip: "198.51.100.20",
          billing_country: "US"},
        large: {amount: "7500.00", device: "laptop", source_ip: "198.51.100.20",
          billing_country: "US"},
        takeover: {amount: "1800.00", device: "unseen", source_ip: "203.0.113.9",
          billing_country: "US"},
        foreign: {amount: "120.00", device: "laptop", source_ip: "192.0.2.50",
          billing_country: "US"},
        proxy: {amount: "95.00", device: "laptop", source_ip: "192.0.2.200",
          billing_country: "US"}
      };
      const fieldIds = {amount: "amount", device: "device", source_ip: "source-ip",
        billing_country: "billing-country"};

      function addTextItem(list, text) {
        const item = document.createElement("li");
        item.textContent = text;
        list.appendChild(item);
      }

      function humanDecision(value) {
        return {
          ALLOW: "Allowed · mock capture",
          REVIEW: "Review recommended",
          HOLD: "Held · mock gateway",
          BLOCK: "Blocked · mock gateway"
        }[value] || "Decision recorded";
      }

      function humanRecommendation(value) {
        return {
          REVIEW: "Review",
          HOLD: "Hold",
          BLOCK: "Block",
          ALLOW: "Low additional concern",
          MANUAL_REVIEW: "Manual review",
          HOLD_PAYMENT: "Hold for review",
          BLOCK_PAYMENT: "Block recommendation"
        }[value] || "Review recommendation";
      }

      function setAdvisory(job) {
        const badge = byId("advisory-badge");
        const message = byId("advisory-message");
        const model = byId("advisory-model");
        const responseJson = byId("advisory-response-json");
        const responseStatus = byId("advisory-response-status");
        const responseCopy = document.querySelector(
          '[data-copy-target="advisory-response-json"]'
        );
        if (job.result && job.response_json) {
          responseJson.textContent = job.response_json;
          responseStatus.textContent =
            "Structured layers are shown separately: agent advice, deterministic " +
            "policy, and simulated payment action.";
          responseCopy.disabled = false;
        } else {
          responseJson.textContent = "No validated advisory response received.";
          responseStatus.textContent =
            "No structured model/service response is available yet.";
          responseCopy.disabled = true;
        }
        badge.className = "badge";
        if (job.status === "PENDING") {
          badge.classList.add("badge-pending");
          badge.textContent = "Checking";
          message.replaceChildren();
          const spinner = document.createElement("span");
          spinner.className = "spinner";
          spinner.setAttribute("aria-hidden", "true");
          message.append(spinner);
          message.append(document.createTextNode(
            "The local model is checking minimized risk signals. About 20 seconds " +
            "when warm, up to two minutes on first load. No payment action is " +
            "waiting on this advice. "
          ));
          const elapsed = document.createElement("strong");
          elapsed.id = "advisory-elapsed";
          message.append(elapsed);
          model.textContent = "";
          return;
        }
        const result = job.result;
        if (!result) {
          badge.classList.add("badge-review");
          badge.textContent = "Manual review";
          message.textContent = job.displayMessage ||
            "The advisory could not be confirmed. " +
            "The mock payment status is unchanged.";
          model.textContent =
            "No validated response. Deterministic policy remains authoritative.";
          return;
        }
        badge.classList.add(
          result.status === "AVAILABLE" ? "badge-good" :
            result.status === "DISABLED" ? "" : "badge-review"
        );
        badge.textContent = result.status === "AVAILABLE" ? "Complete" :
          result.status === "DISABLED" ? "Disabled" : "Manual review";
        const modelSuggestion = result.model_recommendation ?
          humanRecommendation(result.model_recommendation) : "not provided";
        message.textContent = "Model suggestion: " + modelSuggestion +
          ". Effective advisory: " + humanRecommendation(result.recommendation) +
          ". " + result.explanation;
        model.textContent = result.model ?
          result.model + (result.latency_ms === null ? "" :
            " · " + result.latency_ms + " ms") :
          "No model response. Deterministic policy remains authoritative.";
      }

      function setAdvisoryFailure() {
        setAdvisory({
          status: "MANUAL_REVIEW",
          result: null,
          displayMessage: "The advisory could not be confirmed. Human review is " +
            "required; the mock payment status is unchanged."
        });
      }

      async function pollAdvisory(jobId) {
        const startedAt = Date.now();
        const stopAt = startedAt + 210000;
        while (Date.now() < stopAt) {
          await new Promise((resolve) => window.setTimeout(resolve, 1200));
          const elapsedNode = byId("advisory-elapsed");
          if (elapsedNode) {
            elapsedNode.textContent =
              Math.round((Date.now() - startedAt) / 1000) + " s elapsed";
          }
          try {
            const response = await fetch(
              "/demo/advisory-jobs/" + encodeURIComponent(jobId)
            );
            if (!response.ok) throw new Error("status unavailable");
            const job = await response.json();
            if (job.status !== "PENDING") {
              setAdvisory(job);
              return;
            }
          } catch (error) {
            setAdvisoryFailure();
            return;
          }
        }
        setAdvisoryFailure();
      }

      function renderList(id, items, emptyText, toText) {
        const list = byId(id);
        list.replaceChildren();
        if (!items.length) {
          addTextItem(list, emptyText);
          return;
        }
        items.forEach((item) => addTextItem(list, toText(item)));
      }

      function sortJson(value) {
        if (Array.isArray(value)) return value.map(sortJson);
        if (value && typeof value === "object") {
          return Object.fromEntries(
            Object.keys(value).sort().map((key) => [key, sortJson(value[key])])
          );
        }
        return value;
      }

      function describeNetwork(result) {
        const signals = result.derived_signals;
        if (!signals || !signals.ip_country) return "Unknown network";
        let text = signals.ip_country;
        if (signals.ip_is_vpn) text += " · VPN";
        if (signals.ip_is_proxy) text += " · proxy";
        return text;
      }

      function appendCell(row, text, className) {
        const cell = document.createElement("td");
        cell.textContent = text;
        if (className) cell.className = className;
        row.appendChild(cell);
        return cell;
      }

      function renderBreakdown(result, assessment) {
        const body = byId("breakdown");
        body.replaceChildren();
        const items = result.score_breakdown || [];
        if (!items.length) {
          const row = document.createElement("tr");
          const cell = appendCell(
            row, "No rule matched, so nothing was added to the score."
          );
          cell.colSpan = 3;
          body.appendChild(row);
        }
        items.forEach((item) => {
          const row = document.createElement("tr");
          appendCell(row, item.rule_id + " · " + item.name);
          appendCell(row, item.reason);
          appendCell(row, "+" + item.points, "num");
          body.appendChild(row);
        });
        byId("breakdown-total").textContent = String(assessment.risk_score);
        byId("band-note").textContent = "Total " + assessment.risk_score +
          " falls in the " + result.decision.decision +
          " band (see the score bands in How the agent detects fraud).";
      }

      function renderObserved(result) {
        const list = byId("observed");
        list.replaceChildren();
        const s = result.derived_signals;
        if (!s) {
          addTextItem(list, "No derived signals were recorded.");
          return;
        }
        const money = (minor) => new Intl.NumberFormat("en-US", {
          style: "currency", currency: result.payment.currency
        }).format(minor / 100);
        if (s.device_id_present) {
          addTextItem(list, s.device_is_new ?
            "Device: never used in an approved payment by this customer (new)." :
            "Device: matches one this customer used in an approved payment.");
        }
        if (s.ip_lookup_performed) {
          let ip = "IP " + (result.source_ip || "") + " resolves to " + s.ip_country;
          if (s.ip_is_vpn) ip += " and is a VPN";
          if (s.ip_is_proxy) ip += " and is a proxy";
          addTextItem(list, ip + ".");
        } else {
          addTextItem(list, "IP address is not in the IP intelligence data.");
        }
        if (s.billing_country) {
          addTextItem(list, "Billing country is " + s.billing_country +
            (s.ip_country && s.ip_country !== s.billing_country ?
              ", which differs from the IP country." : "."));
        }
        addTextItem(list, "Attempts by this customer in the last " +
          s.window_minutes + " minutes: " + s.attempts_in_window + ".");
        if (s.average_amount_minor !== null && s.amount_ratio !== null) {
          addTextItem(list, "Customer's usual payment is " +
            money(s.average_amount_minor) + " (average of " +
            s.approved_history_count + " approved). This payment is " +
            s.amount_ratio + "x that.");
        } else {
          addTextItem(list, "No approved history in " + result.payment.currency +
            " yet, so the amount cannot be compared.");
        }
      }

      function renderPayment(submission) {
        const result = submission.result;
        const assessment = result.decision.risk_assessment;
        const advisoryJob = submission.advisory_job;
        activeResult = result;
        byId("empty-state").hidden = true;
        byId("result-content").hidden = false;
        byId("decision-title").textContent = humanDecision(result.decision.decision);
        byId("decision-subtitle").textContent =
          assessment.risk_level + " risk · " +
          assessment.triggered_rule_ids.length + " rule(s) matched";
        byId("rule-ids").textContent =
          assessment.triggered_rule_ids.join(", ") || "none";
        byId("risk-score").textContent = String(assessment.risk_score);
        byId("risk-score").setAttribute(
          "aria-label", "Risk score " + assessment.risk_score + " out of 100"
        );
        byId("payment-status").textContent = result.payment.payment_status;
        byId("payment-amount").textContent = new Intl.NumberFormat("en-US", {
          style: "currency", currency: result.payment.currency
        }).format(result.payment.amount_minor / 100);
        byId("payment-region").textContent = describeNetwork(result);
        renderBreakdown(result, assessment);
        renderObserved(result);
        renderList(
          "reasons",
          assessment.reasons,
          "No deterministic risk rules were triggered.",
          (reason) => reason
        );
        renderList(
          "attempts",
          result.attempts,
          "No gateway operation was recorded.",
          (attempt) => attempt.operation + " · " + attempt.outcome +
            (attempt.payment_status ? " · " + attempt.payment_status : "")
        );
        renderList(
          "events",
          result.events,
          "No event was recorded.",
          (event) => event.event_type.replaceAll("_", " ") +
            (event.projected ? " · written to event file" : " · projection pending")
        );
        const caseText = result.case ?
          "Case " + result.case.status + (result.alert ?
            " · alert " + result.alert.status : "") :
          "No case opened";
        byId("case-alert").textContent = caseText;
        byId("email-status").textContent =
          result.email_outbox.status + " · local only";
        byId("projection-status").textContent = result.persistence.status;
        retryButton.hidden = result.persistence.status !== "PENDING";
        byId("transaction-request-json").textContent =
          JSON.stringify(submission.transaction_request, null, 2);
        if (advisoryJob.model_features) {
          byId("model-feature-json").textContent = JSON.stringify(
            sortJson({features: advisoryJob.model_features}),
            null,
            2
          );
          byId("model-payload-status").textContent =
            advisoryJob.submitted_to_advisor ?
              "These exact derived features were supplied to the local advisory." :
              "Preview only; this advisory job did not submit features to a model.";
        } else {
          byId("model-feature-json").textContent = "No model feature payload.";
          byId("model-payload-status").textContent =
            "No advisory service is configured, so no feature payload was prepared.";
        }
        setAdvisory(advisoryJob);
        byId("form-status").textContent =
          "Payment " + result.payment.payment_id + " completed in the mock gateway.";
      }

      document.querySelectorAll("[data-copy-target]").forEach((button) => {
        button.addEventListener("click", async () => {
          const target = byId(button.dataset.copyTarget);
          try {
            await navigator.clipboard.writeText(target.textContent);
            button.textContent = "Copied";
            window.setTimeout(() => { button.textContent = "Copy JSON"; }, 1500);
          } catch (error) {
            byId("form-status").textContent =
              "Clipboard access is unavailable in this browser.";
          }
        });
      });

      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (!form.reportValidity()) return;
        submitButton.disabled = true;
        byId("form-status").textContent =
          "Checking deterministic policy and running the mock payment...";
        const formData = new FormData(form);
        const payload = {
          amount: formData.get("amount"),
          currency: formData.get("currency"),
          customer_reference: formData.get("customer_reference"),
          payment_method: formData.get("payment_method"),
          device: formData.get("device"),
          source_ip: formData.get("source_ip"),
          billing_country: formData.get("billing_country")
        };
        try {
          const response = await fetch("/demo/payment", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
          });
          if (!response.ok) throw new Error("payment analysis failed");
          const submission = await response.json();
          renderPayment(submission);
          if (submission.advisory_job.status === "PENDING") {
            void pollAdvisory(submission.advisory_job.job_id);
          }
        } catch (error) {
          byId("form-status").textContent =
            "The synthetic payment could not be completed. Check the form " +
            "and local service.";
        } finally {
          submitButton.disabled = false;
        }
      });

      document.querySelectorAll("[data-preset]").forEach((button) => {
        button.addEventListener("click", () => {
          const preset = presets[button.dataset.preset];
          Object.keys(preset).forEach((key) => {
            byId(fieldIds[key]).value = preset[key];
          });
          form.requestSubmit();
        });
      });

      const simButton = byId("sim-button");
      function renderSimulation(data) {
        const summary = data.summary;
        byId("sim-patterns").textContent =
          summary.fraud_patterns_caught + " of " + summary.fraud_patterns_total;
        byId("sim-fraud").textContent =
          summary.fraud_payments_flagged + " of " + summary.fraud_payments_total;
        byId("sim-normal").textContent =
          summary.normal_flagged + " of " + summary.normal_total;
        byId("sim-summary").hidden = false;
        const body = byId("sim-body");
        body.replaceChildren();
        data.items.forEach((item) => {
          const row = document.createElement("tr");
          if (item.decision === "BLOCK") row.className = "block";
          else if (item.flagged) row.className = "flag";
          appendCell(row, item.customer_id);
          appendCell(row, new Intl.NumberFormat("en-US", {
            style: "currency", currency: item.currency
          }).format(item.amount_minor / 100), "num");
          appendCell(row, item.device_id);
          appendCell(row, item.source_ip);
          appendCell(row, item.truth_text);
          const decisionCell = document.createElement("td");
          const tag = document.createElement("span");
          tag.className = "tag tag-" + item.decision;
          tag.textContent = item.decision;
          decisionCell.appendChild(tag);
          row.appendChild(decisionCell);
          appendCell(row, String(item.risk_score), "num");
          appendCell(row, item.rule_ids.join(", ") || "none");
          body.appendChild(row);
        });
        byId("sim-table").hidden = false;
      }

      simButton.addEventListener("click", async () => {
        simButton.disabled = true;
        byId("sim-status").textContent =
          "Sending payments through the agent. The local LLM is not used here.";
        try {
          const response = await fetch("/demo/simulate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({count: Number(byId("sim-count").value)})
          });
          if (!response.ok) throw new Error("simulation failed");
          renderSimulation(await response.json());
          byId("sim-status").textContent =
            "Done. Rows shaded yellow were held for review; red were blocked.";
        } catch (error) {
          byId("sim-status").textContent =
            "The simulation could not be completed. Check the local service.";
        } finally {
          simButton.disabled = false;
        }
      });

      retryButton.addEventListener("click", async () => {
        retryButton.disabled = true;
        try {
          const response = await fetch("/demo/retry-projection", { method: "POST" });
          if (!response.ok) throw new Error("projection retry failed");
          const projection = await response.json();
          byId("projection-status").textContent = projection.status;
          retryButton.hidden = projection.status !== "PENDING";
          if (activeResult) {
            byId("form-status").textContent = projection.status === "PROJECTED" ?
              "Event history was written to the local event file." :
              "Event file is still pending; SQLite remains authoritative.";
          }
        } catch (error) {
          byId("form-status").textContent =
            "Could not update the local event file. Stored SQLite data is unchanged.";
        } finally {
          retryButton.disabled = false;
        }
      });
    </script>
  </body>
</html>
"""


def create_demo_app(
    *,
    api_key: str,
    data_directory: Path | None = None,
    advisory_service: TransactionAdvisoryService | None = None,
    automatic_advisory: bool = False,
    trusted_client_cidrs: tuple[str, ...] = (),
) -> FastAPI:
    """Create the local demo app with a tenant-bound, caller-supplied API key."""
    try:
        trusted_client_networks = tuple(
            ip_network(cidr, strict=False) for cidr in trusted_client_cidrs
        )
    except ValueError as error:
        raise ValueError("trusted client CIDRs must be valid IP networks") from error
    api_key_settings = ApiKeySettings(
        tenant_api_keys=(
            TenantApiKey(
                api_key=SecretStr(api_key),
                tenant_id=_DEMO_TENANT,
                actor=_DEMO_ACTOR,
            ),
        )
    )
    demo_service = _DemoService(
        data_directory
        if data_directory is not None
        else Path.cwd() / ".payment-fraud-demo",
        advisory_service,
        automatic_advisory,
    )
    app = create_app(demo_service.pipeline, api_key_settings)
    app.state.demo_service = demo_service
    app.state.trusted_client_networks = trusted_client_networks
    app.router.add_event_handler("shutdown", demo_service.close)

    @app.get(
        "/demo",
        response_class=HTMLResponse,
        include_in_schema=False,
        dependencies=[Depends(_require_demo_service)],
    )
    def demo_page() -> str:
        return _DEMO_HTML.replace("<!--RULES_TABLE-->", _rules_table_html())

    @app.post(
        "/demo/run",
        response_model=DemoRunResult,
        include_in_schema=False,
    )
    def run_demo(
        scenario_request: DemoScenarioRequest,
        service: Annotated[_DemoService, Depends(_require_demo_service)],
    ) -> DemoRunResult:
        try:
            return service.run(scenario_request.scenario)
        except DemoStorageError as error:
            raise HTTPException(
                status_code=503,
                detail=f"demo persistence failed: {error.code}",
            ) from error

    @app.post(
        "/demo/payment",
        response_model=DemoPaymentSubmission,
        include_in_schema=False,
    )
    def submit_demo_payment(
        payment_request: DemoPaymentRequest,
        service: Annotated[_DemoService, Depends(_require_demo_service)],
    ) -> DemoPaymentSubmission:
        try:
            result, decision, context, transaction_request = service.submit_payment(
                payment_request
            )
            advisory_job = service.start_advisory_job(decision, context, result)
            return DemoPaymentSubmission(
                result=result,
                transaction_request=transaction_request,
                advisory_job=advisory_job,
            )
        except DemoStorageError as error:
            raise HTTPException(
                status_code=503,
                detail=f"demo persistence failed: {error.code}",
            ) from error

    @app.get(
        "/demo/advisory-jobs/{job_id}",
        response_model=DemoAdvisoryJob,
        include_in_schema=False,
    )
    def get_demo_advisory_job(
        job_id: str,
        service: Annotated[_DemoService, Depends(_require_demo_service)],
    ) -> DemoAdvisoryJob:
        job = service.get_advisory_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="advisory job not found")
        return job

    @app.post(
        "/demo/advisory",
        response_model=DemoAdvisoryResult,
        include_in_schema=False,
    )
    def run_advisory(
        scenario_request: DemoScenarioRequest,
        service: Annotated[_DemoService, Depends(_require_demo_service)],
    ) -> DemoAdvisoryResult:
        return service.run_advisory(scenario_request.scenario)

    @app.post(
        "/demo/simulate",
        response_model=DemoSimulationResult,
        include_in_schema=False,
    )
    def simulate_traffic(
        simulation_request: DemoSimulationRequest,
        service: Annotated[_DemoService, Depends(_require_demo_service)],
    ) -> DemoSimulationResult:
        try:
            return service.simulate(simulation_request.count)
        except DemoStorageError as error:
            raise HTTPException(
                status_code=503,
                detail=f"demo persistence failed: {error.code}",
            ) from error

    @app.post(
        "/demo/retry-projection",
        response_model=DemoPersistenceView,
        include_in_schema=False,
    )
    def retry_projection(
        service: Annotated[_DemoService, Depends(_require_demo_service)],
    ) -> DemoPersistenceView:
        try:
            return service.retry_projection()
        except DemoStorageError as error:
            raise HTTPException(
                status_code=503,
                detail=f"demo persistence failed: {error.code}",
            ) from error

    return app


def _require_demo_service(request: Request) -> _DemoService:
    client = request.client
    try:
        address = ip_address(client.host) if client is not None else None
    except ValueError:
        address = None
    trusted_networks = getattr(request.app.state, "trusted_client_networks", ())
    is_trusted = address is not None and (
        address.is_loopback
        or any(address in network for network in trusted_networks)
    )
    if not is_trusted:
        raise HTTPException(status_code=403, detail="local demo access required")
    service = getattr(request.app.state, "demo_service", None)
    if not isinstance(service, _DemoService):
        raise RuntimeError("local demo service is not configured")
    return service


def _raw_context(payment: RawPayment, payment_id: str) -> TransactionContext:
    """Raw observations only. The agent derives every risk signal itself."""
    return TransactionContext(
        payment=PaymentContext(
            payment_method=payment.payment_method,
            gateway="mock",
            payment_id=payment_id,
        ),
        device=DeviceContext(device_id=payment.device_id),
        ip=IpContext(ip_address=payment.source_ip),
        location=LocationContext(country_code=payment.billing_country),
        metadata={"synthetic": True},
    )


def _scenario_payment(scenario: DemoScenario) -> RawPayment:
    customer = FORM_CUSTOMERS[0]
    laptop = laptop_id(customer)
    unseen = f"unseen-device-{scenario.value}"
    amount, device, ip = {
        DemoScenario.BASELINE: (12_500, laptop, DemoSourceIp.HOME_US),
        DemoScenario.HIGH_AMOUNT: (750_000, laptop, DemoSourceIp.HOME_US),
        DemoScenario.NEW_DEVICE_HIGH_VALUE: (150_000, unseen, DemoSourceIp.HOME_US),
        DemoScenario.LOCATION_SIGNAL: (
            12_500,
            laptop,
            DemoSourceIp.HIGH_RISK_COUNTRY,
        ),
        DemoScenario.PROXY_SIGNAL: (12_500, laptop, DemoSourceIp.OPEN_PROXY),
        DemoScenario.COMBINED_SIGNALS: (
            750_000,
            unseen,
            DemoSourceIp.HIGH_RISK_COUNTRY,
        ),
    }[scenario]
    return RawPayment(
        customer_id=customer,
        amount_minor=amount,
        currency="USD",
        payment_method="mock_card",
        device_id=device,
        source_ip=ip.value,
        billing_country="US",
    )


def _score_breakdown(decision: FraudDecision) -> tuple[DemoScoreItem, ...]:
    assessment = decision.risk_assessment
    return tuple(
        DemoScoreItem(
            rule_id=rule_id,
            name=RULE_CATALOG.get(rule_id, (rule_id, ""))[0],
            points=DEFAULT_RULE_WEIGHTS.get(rule_id, 0),
            reason=reason,
        )
        for rule_id, reason in zip(
            assessment.triggered_rule_ids, assessment.reasons, strict=False
        )
    )


def _simulation_summary(items: list[DemoSimulatedPayment]) -> DemoSimulationSummary:
    normal = [item for item in items if item.truth == TrafficLabel.NORMAL.value]
    fraud = [item for item in items if item.truth != TrafficLabel.NORMAL.value]
    patterns: dict[int, bool] = {}
    for item in fraud:
        patterns[item.group] = patterns.get(item.group, False) or item.flagged
    return DemoSimulationSummary(
        total=len(items),
        normal_total=len(normal),
        normal_flagged=sum(item.flagged for item in normal),
        fraud_patterns_total=len(patterns),
        fraud_patterns_caught=sum(patterns.values()),
        fraud_payments_total=len(fraud),
        fraud_payments_flagged=sum(item.flagged for item in fraud),
    )


def _rules_table_html() -> str:
    rows = "".join(
        f"<tr><td>{rule_id}</td><td>{name}</td><td>{trigger}</td>"
        f"<td>+{DEFAULT_RULE_WEIGHTS[rule_id]}</td></tr>"
        for rule_id, (name, trigger) in RULE_CATALOG.items()
    )
    policy = PolicyConfig()
    bands = (
        f"<tr><td>0&ndash;{policy.allow_max}</td><td>ALLOW</td>"
        "<td>Payment captured</td></tr>"
        f"<tr><td>{policy.allow_max + 1}&ndash;{policy.review_max}</td>"
        "<td>REVIEW</td><td>Held for a person to review</td></tr>"
        f"<tr><td>{policy.review_max + 1}&ndash;{policy.hold_max}</td>"
        "<td>HOLD</td><td>Held, likely fraud</td></tr>"
        f"<tr><td>{policy.hold_max + 1}&ndash;100</td><td>BLOCK</td>"
        "<td>Payment blocked</td></tr>"
    )
    return (
        '<table class="signal-table"><thead><tr><th>Rule</th><th>What it checks</th>'
        "<th>Fires when</th><th>Points</th></tr></thead><tbody>"
        f"{rows}</tbody></table>"
        '<table class="signal-table"><thead><tr><th>Total score</th>'
        "<th>Decision</th><th>Mock payment</th></tr></thead><tbody>"
        f"{bands}</tbody></table>"
    )


def _manual_review_result(
    decision: FraudDecision,
    explanation: str,
) -> AdvisoryResult:
    deterministic_floor = disabled_advisory(decision)
    recommendation = deterministic_floor.recommendation
    if recommendation not in {
        AdvisoryRecommendation.HOLD_PAYMENT,
        AdvisoryRecommendation.BLOCK_PAYMENT,
    }:
        recommendation = AdvisoryRecommendation.MANUAL_REVIEW
    return deterministic_floor.model_copy(
        update={
            "status": AdvisoryStatus.MANUAL_REVIEW,
            "recommendation": recommendation,
            "reason_codes": (AdvisoryReasonCode.ADVISORY_UNAVAILABLE,),
            "explanation": explanation,
        }
    )


def _advisory_response_json(
    result: AdvisoryResult,
    policy_decision: DemoPolicyDecision,
    simulated_payment_action: DemoPaymentAction,
) -> str:
    return DemoDecisionResponse(
        agent_recommendation=result,
        policy_decision=policy_decision,
        simulated_payment_action=simulated_payment_action,
    ).model_dump_json(indent=2)


def _alert_severity(decision: FraudDecision) -> AlertSeverity:
    if decision.risk_assessment.risk_score <= 20:
        return AlertSeverity.LOW
    if decision.risk_assessment.risk_score <= 60:
        return AlertSeverity.MEDIUM
    if decision.risk_assessment.risk_score <= 80:
        return AlertSeverity.HIGH
    return AlertSeverity.CRITICAL


def main() -> None:
    """Run the demo locally with a fresh API key for this process."""
    import uvicorn

    host = os.getenv("FRAUD_DEMO_HOST", "127.0.0.1")
    port = int(os.getenv("FRAUD_DEMO_PORT", "8000"))
    data_directory = Path(
        os.getenv("FRAUD_DEMO_DATA_DIR", ".payment-fraud-demo")
    )
    trusted_client_cidrs = tuple(
        cidr.strip()
        for cidr in os.getenv("FRAUD_DEMO_TRUSTED_CLIENT_CIDRS", "").split(",")
        if cidr.strip()
    )
    automatic_advisory = (
        os.getenv("FRAUD_DEMO_AUTOMATIC_ADVISORY", "").strip() == "1"
    )
    api_key = secrets.token_urlsafe(32)
    model_advisor = OllamaTransactionAdvisor(OllamaSettings.from_environment())
    app = create_demo_app(
        api_key=api_key,
        data_directory=data_directory,
        advisory_service=TransactionAdvisoryService(model_advisor),
        automatic_advisory=automatic_advisory,
        trusted_client_cidrs=trusted_client_cidrs,
    )
    print(f"Local-only demo API key (ephemeral): {api_key}", flush=True)
    print(f"Open http://127.0.0.1:{port}/demo", flush=True)
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
