"""Local synthetic-only web demo for the fraud analysis pipeline."""

import logging
import os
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
    AssessmentComponents,
    FraudCaseService,
    RuleBasedTransactionAssessor,
    TransactionAdvisoryService,
    TransactionAnalysisPipeline,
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
from fraud_detection.demo_storage import (
    DemoStorageError,
    DemoStore,
    EventProjectionResult,
    StoredAttempt,
    StoredEmailOutboxEntry,
    StoredEvent,
    StoredPayment,
)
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
from fraud_detection.policy import PolicyConfig, PolicyEngine
from fraud_detection.rules import RuleSet, build_rule_engine
from fraud_detection.scoring import RiskScoringConfig, WeightedRiskScorer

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


class DemoRegion(StrEnum):
    WEST = "west"
    NORTH = "north"
    EAST = "east"
    XZ_TEST = "xz_test"


_REGION_LABELS = {
    DemoRegion.WEST: "demo-region-west",
    DemoRegion.NORTH: "demo-region-north",
    DemoRegion.EAST: "demo-region-east",
    DemoRegion.XZ_TEST: "demo-region-xz-test",
}


class DemoPaymentRequest(BaseModel):
    """Bounded synthetic fields mapped to the versioned transaction contract."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    amount: Decimal = Field(
        gt=Decimal("0"),
        le=Decimal("100000"),
        max_digits=8,
        decimal_places=2,
    )
    currency: Literal["USD"] = "USD"
    customer_reference: DemoCustomerReference
    payment_method: DemoPaymentMethod
    region: DemoRegion
    new_device: bool = False
    vpn_or_proxy: bool = False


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
        self.pipeline = _build_pipeline()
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
        amount_minor, region, context = _scenario_values(scenario, sequence)
        result, _, _, _ = self._run_transaction(
            sequence=sequence,
            amount_minor=amount_minor,
            customer_id=f"demo-customer-{sequence:06d}",
            region=region,
            context=context,
            scenario=scenario,
        )
        return result

    def submit_payment(
        self,
        payment_request: DemoPaymentRequest,
    ) -> tuple[DemoRunResult, FraudDecision, TransactionContext, TransactionRequest]:
        sequence = self.store.next_sequence()
        context = _payment_form_context(payment_request, sequence)
        return self._run_transaction(
            sequence=sequence,
            amount_minor=int(payment_request.amount * 100),
            customer_id=payment_request.customer_reference,
            region=_REGION_LABELS[payment_request.region],
            context=context,
            scenario=None,
        )

    def _run_transaction(
        self,
        *,
        sequence: int,
        amount_minor: int,
        customer_id: str,
        region: str,
        context: TransactionContext,
        scenario: DemoScenario | None,
    ) -> tuple[DemoRunResult, FraudDecision, TransactionContext, TransactionRequest]:
        transaction_id = f"demo-txn-{sequence:06d}"
        payment_id = f"demo-payment-{sequence:06d}"
        currency = "USD"
        transaction_request = TransactionRequest(
            tenant_id=_DEMO_TENANT,
            transaction_id=transaction_id,
            customer_id=customer_id,
            amount_minor=amount_minor,
            currency=currency,
            timestamp=datetime.now(UTC),
            context=context,
        )
        correlation_id = f"demo-correlation-{sequence:06d}"
        decision = self.pipeline.analyze(
            transaction_request,
            analysis_context=AnalysisContext(
                tenant_id=_DEMO_TENANT,
                actor=_DEMO_ACTOR,
                correlation_id=correlation_id,
                request_id=transaction_id,
            ),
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
                            "source": (
                                scenario.value
                                if scenario is not None
                                else "synthetic_payment_form"
                            ),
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
                        "source": (
                            scenario.value
                            if scenario is not None
                            else "synthetic_payment_form"
                        ),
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
        amount_minor, _, context = _scenario_values(scenario, 0)
        transaction_id = f"demo-advisory-{scenario.value}"
        decision = self.pipeline.analyze(
            TransactionRequest(
                tenant_id=_DEMO_TENANT,
                transaction_id=transaction_id,
                customer_id="demo-advisory-customer",
                amount_minor=amount_minor,
                currency="USD",
                timestamp=datetime.now(UTC),
                context=context,
            ),
            analysis_context=AnalysisContext(
                tenant_id=_DEMO_TENANT,
                actor=_DEMO_ACTOR,
                correlation_id=transaction_id,
                request_id=transaction_id,
            ),
        )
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
          <div class="eyebrow">Payment risk workbench · local demo</div>
          <h1>Test a synthetic payment</h1>
          <p>Enter safe, simulated transaction details to see deterministic
            fraud checks, a mock payment outcome, and a background LLM advisory.</p>
        </div>
        <span class="local-tag">LOCAL · MOCK ONLY</span>
      </header>
      <p class="notice"><strong>Safety boundary:</strong> use only invented demo values.
        This form has no card number, CVV, bank credential, live token, or real payment
        integration. The LLM only advises; deterministic policy controls the
        mock outcome.</p>
      <main class="layout">
        <section class="card" aria-labelledby="form-title">
          <h2 id="form-title">Synthetic payment details</h2>
          <form id="payment-form">
            <div class="form-grid">
              <div class="field">
                <label for="amount">Amount</label>
                <input id="amount" name="amount" type="number" min="0.01" max="100000"
                  step="0.01" value="125.00" required>
                <span class="hint">USD · test rule thresholds are configured
                  in USD.</span>
              </div>
              <div class="field">
                <label for="currency">Currency</label>
                <select id="currency" name="currency">
                  <option value="USD">USD — US dollar</option>
                </select>
                <span class="hint">Only supported demo currency.</span>
              </div>
              <div class="field field-wide">
                <label for="customer-reference">Synthetic customer reference</label>
                <select id="customer-reference" name="customer_reference">
                  <option value="demo-customer-001">Demo customer 001</option>
                  <option value="demo-customer-002">Demo customer 002</option>
                  <option value="synthetic-customer-003">Synthetic customer 003</option>
                </select>
                <span class="hint">Fixed synthetic choices only; arbitrary text is
                  not accepted.</span>
              </div>
              <div class="field">
                <label for="payment-method">Mock payment method</label>
                <select id="payment-method" name="payment_method">
                  <option value="mock_card">Simulated card</option>
                  <option value="mock_bank_transfer">Simulated bank transfer</option>
                </select>
              </div>
              <div class="field">
                <label for="region">Synthetic region</label>
                <select id="region" name="region">
                  <option value="west">Demo region · West</option>
                  <option value="north">Demo region · North</option>
                  <option value="east">Demo region · East</option>
                  <option value="xz_test">Test region · XZ risk signal</option>
                </select>
              </div>
            </div>
            <div class="checks">
              <div class="check">
                <input id="new-device" name="new_device" type="checkbox">
                <label for="new-device">New device signal
                  <span>Adds a generated demo device indicator.</span>
                </label>
              </div>
              <div class="check">
                <input id="vpn-proxy" name="vpn_or_proxy" type="checkbox">
                <label for="vpn-proxy">VPN / proxy signal
                  <span>Uses a reserved documentation IP, never your network
                    address.</span>
                </label>
              </div>
            </div>
            <details>
              <summary>What signals does this form provide?</summary>
              <p class="payload-note">The deterministic rules evaluate the fields
                below. The local model receives only the derived booleans and
                deterministic summary shown with the result, not raw identities,
                amount, IP address, or payment references.</p>
              <table class="signal-table">
                <thead><tr><th>Form field</th><th>Meaning and deterministic rule</th>
                  <th>Model input</th></tr></thead>
                <tbody>
                  <tr><td>Amount + USD</td><td>R002 at $5,000; R006 at $1,000
                    when New device is checked.</td><td>Only
                    <code>high_amount_signal</code> (derived from R002/R006).</td></tr>
                  <tr><td>New device</td><td>Creates a synthetic device marker;
                    combines with amount for R006.</td><td>
                    <code>new_device_signal</code>.</td></tr>
                  <tr><td>Test region · XZ</td><td>Sets synthetic country XZ;
                    triggers configured rule R014.</td><td>
                    <code>location_signal</code>.</td></tr>
                  <tr><td>VPN / proxy</td><td>Sets a synthetic network flag and
                    reserved documentation IP; triggers R016.</td><td>
                    <code>network_risk_signal</code>.</td></tr>
                  <tr><td>Customer reference / payment method</td>
                    <td>Fixed synthetic customer and mock payment values.</td>
                    <td>Not sent to the model.</td></tr>
                </tbody>
              </table>
            </details>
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
              <div class="metric"><span class="metric-label">Synthetic region</span>
                <span id="payment-region" class="metric-value"></span></div>
            </div>
            <section class="section">
              <h3>Why this decision?</h3>
              <ul id="reasons" class="reason-list"></ul>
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
      <p class="footnote">All references, regions, device/network signals, and payment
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
            "The local model is checking minimized risk signals. First load may take " +
            "up to two minutes. No payment action is waiting on this advice."
          ));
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
        const stopAt = Date.now() + 210000;
        while (Date.now() < stopAt) {
          await new Promise((resolve) => window.setTimeout(resolve, 1200));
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
        byId("payment-region").textContent = result.payment.region.replace(
          "demo-region-", "Demo · "
        );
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
          region: formData.get("region"),
          new_device: byId("new-device").checked,
          vpn_or_proxy: byId("vpn-proxy").checked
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
        return _DEMO_HTML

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


def _build_pipeline() -> TransactionAnalysisPipeline:
    rules = RuleSet.model_validate(
        {
            "rules": [
                {"rule_id": "R002", "thresholds_minor": {"USD": 500_000}},
                {"rule_id": "R006", "thresholds_minor": {"USD": 100_000}},
                {"rule_id": "R014", "country_codes": ["XZ"]},
                {"rule_id": "R016"},
            ]
        }
    )
    scorer = WeightedRiskScorer(
        RiskScoringConfig(
            rule_weights={
                "R002": 40,
                "R006": 40,
                "R014": 40,
                "R016": 40,
            }
        )
    )
    components = AssessmentComponents(
        rule_engine=build_rule_engine(rules),
        risk_scorer=scorer,
        policy=PolicyEngine(PolicyConfig()),
    )
    return TransactionAnalysisPipeline(
        RuleBasedTransactionAssessor(
            components.rule_engine,
            components.risk_scorer,
            components.policy,
            tenant_components={_DEMO_TENANT: components},
        )
    )


def _scenario_values(
    scenario: DemoScenario,
    sequence: int,
) -> tuple[int, str, TransactionContext]:
    amount_minor = (
        750_000
        if scenario in {
            DemoScenario.HIGH_AMOUNT,
            DemoScenario.NEW_DEVICE_HIGH_VALUE,
            DemoScenario.COMBINED_SIGNALS,
        }
        else 12_500
    )
    is_new_device = scenario in {
        DemoScenario.NEW_DEVICE_HIGH_VALUE,
        DemoScenario.COMBINED_SIGNALS,
    }
    has_location_signal = scenario in {
        DemoScenario.LOCATION_SIGNAL,
        DemoScenario.COMBINED_SIGNALS,
    }
    has_proxy_signal = scenario in {
        DemoScenario.PROXY_SIGNAL,
        DemoScenario.COMBINED_SIGNALS,
    }
    regions = {
        DemoScenario.BASELINE: "demo-region-west",
        DemoScenario.HIGH_AMOUNT: "demo-region-north",
        DemoScenario.NEW_DEVICE_HIGH_VALUE: "demo-region-west",
        DemoScenario.LOCATION_SIGNAL: "demo-region-xz-test",
        DemoScenario.PROXY_SIGNAL: "demo-region-east",
        DemoScenario.COMBINED_SIGNALS: "demo-region-xz-test",
    }
    return amount_minor, regions[scenario], TransactionContext(
        payment=PaymentContext(
            payment_method="mock",
            gateway="mock",
            payment_id=f"demo-payment-{sequence:06d}",
        ),
        device=(
            {"device_id": f"demo-device-{sequence:06d}", "is_new": True}
            if is_new_device
            else None
        ),
        ip=(
            IpContext(
                ip_address="198.51.100.10",
                country_code="XZ" if has_location_signal else None,
                is_vpn=has_proxy_signal,
                is_proxy=has_proxy_signal,
            )
            if has_proxy_signal or has_location_signal
            else None
        ),
        location=LocationContext(country_code="XZ") if has_location_signal else None,
        metadata={"synthetic": True, "scenario": scenario.value},
    )


def _payment_form_context(
    payment_request: DemoPaymentRequest,
    sequence: int,
) -> TransactionContext:
    has_location_signal = payment_request.region is DemoRegion.XZ_TEST
    country_code = "XZ" if has_location_signal else None
    return TransactionContext(
        payment=PaymentContext(
            payment_method=payment_request.payment_method.value,
            gateway="mock",
            payment_id=f"demo-payment-{sequence:06d}",
        ),
        device=(
            DeviceContext(
                device_id=f"demo-device-{sequence:06d}",
                is_new=True,
            )
            if payment_request.new_device
            else None
        ),
        ip=(
            IpContext(
                ip_address="198.51.100.10",
                country_code=country_code,
                is_vpn=payment_request.vpn_or_proxy,
                is_proxy=payment_request.vpn_or_proxy,
            )
            if payment_request.vpn_or_proxy or has_location_signal
            else None
        ),
        location=(
            LocationContext(country_code="XZ", region="synthetic")
            if has_location_signal
            else None
        ),
        metadata={"synthetic": True, "region": payment_request.region.value},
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
