"""Signals the agent derives itself from raw transaction facts."""

from pydantic import BaseModel, ConfigDict, Field

from fraud_detection.contracts.v1 import TransactionContext

DERIVED_SIGNALS_KEY = "derived_signals"


class DerivedSignals(BaseModel):
    """Facts the detection layer computed; callers cannot supply or override them."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    attempts_in_window: int = Field(ge=1)
    window_minutes: int = Field(ge=1)
    approved_history_count: int = Field(ge=0)
    average_amount_minor: int | None = None
    amount_ratio: float | None = None
    device_id_present: bool = False
    device_is_new: bool | None = None
    known_device_count: int = Field(default=0, ge=0)
    ip_lookup_performed: bool = False
    ip_country: str | None = None
    ip_is_vpn: bool | None = None
    ip_is_proxy: bool | None = None
    billing_country: str | None = None


def signals_from_context(context: TransactionContext) -> DerivedSignals | None:
    """Return the derived signals attached to a context, if the agent computed any."""
    raw = context.metadata.get(DERIVED_SIGNALS_KEY)
    if not isinstance(raw, dict):
        return None
    return DerivedSignals.model_validate(raw)
