"""API-key authentication for protected HTTP operations."""

from secrets import compare_digest
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader
from pydantic import (
    BaseModel,
    ConfigDict,
    SecretStr,
    field_validator,
    model_validator,
)

from fraud_detection.contracts.v1.models import NonEmptyString

_API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


class ApiKeyPrincipal(BaseModel):
    """Tenant and stable actor identity bound to one configured API key."""

    model_config = ConfigDict(frozen=True)

    tenant_id: NonEmptyString
    actor: NonEmptyString


class TenantApiKey(BaseModel):
    """One tenant-bound credential; actor is a configured service identity."""

    model_config = ConfigDict(frozen=True)

    api_key: SecretStr
    tenant_id: NonEmptyString
    actor: NonEmptyString

    @field_validator("api_key")
    @classmethod
    def require_minimum_key_length(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 32:
            raise ValueError("API keys must contain at least 32 characters")
        return value

    def principal(self) -> ApiKeyPrincipal:
        return ApiKeyPrincipal(tenant_id=self.tenant_id, actor=self.actor)


class ApiKeySettings(BaseModel):
    """Validated shared and tenant-bound keys, masked in representations."""

    model_config = ConfigDict(frozen=True)

    api_key: SecretStr | None = None
    tenant_api_keys: tuple[TenantApiKey, ...] = ()
    allow_shared_analysis: bool = False
    shared_analysis_tenant_id: NonEmptyString | None = None
    shared_analysis_actor: NonEmptyString = "shared-api-key"

    @field_validator("api_key")
    @classmethod
    def require_minimum_key_length(
        cls, value: SecretStr | None
    ) -> SecretStr | None:
        if value is not None and len(value.get_secret_value()) < 32:
            raise ValueError("API keys must contain at least 32 characters")
        return value

    @model_validator(mode="after")
    def validate_key_configuration(self) -> "ApiKeySettings":
        configured_keys = [
            key.get_secret_value()
            for key in (
                ([self.api_key] if self.api_key is not None else [])
                + [entry.api_key for entry in self.tenant_api_keys]
            )
        ]
        if not configured_keys:
            raise ValueError("at least one API key must be configured")
        if len(set(configured_keys)) != len(configured_keys):
            raise ValueError("API keys must be unique")
        if self.allow_shared_analysis and (
            self.api_key is None or self.shared_analysis_tenant_id is None
        ):
            raise ValueError(
                "shared analysis requires an application key and tenant ID"
            )
        if not self.allow_shared_analysis and (
            self.shared_analysis_tenant_id is not None
        ):
            raise ValueError(
                "shared_analysis_tenant_id requires allow_shared_analysis"
            )
        return self

    def authenticate(
        self, candidate: str | None
    ) -> tuple[bool, ApiKeyPrincipal | None]:
        """Check all configured keys and return tenant identity when bound."""
        if candidate is None:
            return False, None

        supplied = candidate.encode("utf-8")
        is_valid = False
        matched_tenant_key: TenantApiKey | None = None
        if self.api_key is not None:
            is_valid = compare_digest(
                supplied,
                self.api_key.get_secret_value().encode("utf-8"),
            )
        for tenant_key in self.tenant_api_keys:
            matched = compare_digest(
                supplied,
                tenant_key.api_key.get_secret_value().encode("utf-8"),
            )
            is_valid = is_valid or matched
            if matched:
                matched_tenant_key = tenant_key
        return (
            is_valid,
            matched_tenant_key.principal() if matched_tenant_key is not None else None,
        )

    def matches(self, candidate: str | None) -> bool:
        """Compare key bytes with the standard-library constant-time primitive."""
        return self.authenticate(candidate)[0]

    @property
    def analysis_auth_configured(self) -> bool:
        return bool(self.tenant_api_keys) or (
            self.api_key is not None and self.allow_shared_analysis
        )


async def require_api_key(
    request: Request,
    api_key: Annotated[str | None, Security(_API_KEY_HEADER)],
) -> None:
    """Reject protected requests unless authentication is configured and valid."""
    settings = getattr(request.app.state, "api_key_settings", None)
    if not isinstance(settings, ApiKeySettings):
        raise HTTPException(
            status_code=503,
            detail="API authentication is not configured",
        )
    is_valid, principal = settings.authenticate(api_key)
    if not is_valid:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    request.state.api_key_principal = principal


async def require_tenant_api_key(
    request: Request,
    _: Annotated[None, Depends(require_api_key)],
) -> ApiKeyPrincipal:
    """Require a credential explicitly bound to a tenant and actor."""
    principal = getattr(request.state, "api_key_principal", None)
    if not isinstance(principal, ApiKeyPrincipal):
        raise HTTPException(
            status_code=403,
            detail="Tenant-scoped API key required",
        )
    return principal


async def require_analysis_principal(
    request: Request,
    _: Annotated[None, Depends(require_api_key)],
) -> ApiKeyPrincipal:
    """Resolve tenant identity or an explicitly enabled single-tenant key."""
    principal = getattr(request.state, "api_key_principal", None)
    if isinstance(principal, ApiKeyPrincipal):
        return principal

    settings = getattr(request.app.state, "api_key_settings", None)
    if isinstance(settings, ApiKeySettings) and settings.allow_shared_analysis:
        tenant_id = settings.shared_analysis_tenant_id
        if tenant_id is not None:
            return ApiKeyPrincipal(
                tenant_id=tenant_id,
                actor=settings.shared_analysis_actor,
            )
    raise HTTPException(
        status_code=403,
        detail="Tenant-scoped API key required for transaction analysis",
    )
