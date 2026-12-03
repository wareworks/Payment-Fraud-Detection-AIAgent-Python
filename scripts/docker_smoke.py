"""Smoke-check the local Docker demo from inside its container."""

import json
import os
from urllib.request import Request, urlopen

from pydantic import BaseModel

from fraud_detection.demo import DemoRunResult

BASE_URL = "http://127.0.0.1:8000"


class HealthResponse(BaseModel):
    status: str


getuid = getattr(os, "getuid", None)
if callable(getuid) and getuid() == 0:
    raise SystemExit("demo container must not run as root")

for health_path, expected_status in (
    ("/health/live", "alive"),
    ("/health/ready", "ready"),
):
    with urlopen(f"{BASE_URL}{health_path}", timeout=5) as response:
        health = HealthResponse.model_validate_json(response.read())
    if health.status != expected_status:
        raise SystemExit(f"{health_path} returned an unexpected status")

with urlopen(f"{BASE_URL}/demo", timeout=5) as response:
    page = response.read().decode("utf-8")
if (
    "Synthetic payment details" not in page
    or '<form id="payment-form">' not in page
    or "Inspect agent, policy, and mock-action JSON" not in page
):
    raise SystemExit("demo page did not expose the readable synthetic payment form")

request = Request(
    f"{BASE_URL}/demo/run",
    data=json.dumps({"scenario": "baseline"}).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urlopen(request, timeout=10) as response:
    result = DemoRunResult.model_validate_json(response.read())

if (
    result.decision.decision.value != "ALLOW"
    or result.payment.payment_status != "CAPTURED"
    or result.persistence.status != "PROJECTED"
    or len(result.attempts) != 2
    or len(result.events) != 2
    or result.email_outbox.status != "QUEUED"
):
    raise SystemExit("baseline scenario did not complete as expected")

print("Docker smoke check passed: health, UI, mock payment, persistence, and outbox.")
