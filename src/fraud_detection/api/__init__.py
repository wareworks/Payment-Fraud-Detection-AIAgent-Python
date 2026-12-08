"""HTTP API adapter for the public fraud-analysis contracts."""

from fraud_detection.api.app import create_app, get_transaction_pipeline
from fraud_detection.api.case_routes import FraudCasePrincipal
from fraud_detection.api.security import (
    ApiKeyPrincipal,
    ApiKeySettings,
    TenantApiKey,
)

__all__ = [
    "ApiKeyPrincipal",
    "ApiKeySettings",
    "FraudCasePrincipal",
    "TenantApiKey",
    "create_app",
    "get_transaction_pipeline",
]
