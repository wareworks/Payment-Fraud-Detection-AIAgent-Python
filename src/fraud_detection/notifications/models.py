"""Validated notification routing configuration and delivery outcomes."""

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
    model_validator,
)

from fraud_detection.contracts.v1 import AlertSeverity

type ChannelId = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
type EventType = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


def _require_timezone(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must include a timezone")
    return value


type AwareDateTime = Annotated[datetime, AfterValidator(_require_timezone)]


class NotificationChannelConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    channel_id: ChannelId
    enabled: StrictBool = False
    event_types: tuple[EventType, ...] = Field(default_factory=tuple)
    severities: tuple[AlertSeverity, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def routing_values_must_be_unique(self) -> Self:
        if len(self.event_types) != len(set(self.event_types)):
            raise ValueError("event_types must be unique")
        if len(self.severities) != len(set(self.severities)):
            raise ValueError("severities must be unique")
        return self

    def matches(self, event_type: str, severity: AlertSeverity) -> bool:
        return (
            (not self.event_types or event_type in self.event_types)
            and (not self.severities or severity in self.severities)
        )


class NotificationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    channels: tuple[NotificationChannelConfig, ...] = Field(default_factory=tuple)
    max_retries: int = Field(default=0, ge=0, strict=True)

    @model_validator(mode="after")
    def channel_ids_must_be_unique(self) -> Self:
        channel_ids = [channel.channel_id for channel in self.channels]
        if len(channel_ids) != len(set(channel_ids)):
            raise ValueError("channel_ids must be unique")
        return self


class NotificationDeliveryStatus(StrEnum):
    DELIVERED = "DELIVERED"
    FAILED = "FAILED"
    DISABLED = "DISABLED"
    UNCONFIGURED = "UNCONFIGURED"


class NotificationDispatchStatus(StrEnum):
    DELIVERED = "DELIVERED"
    PARTIAL_FAILURE = "PARTIAL_FAILURE"
    FAILED = "FAILED"
    DISABLED = "DISABLED"
    NO_ROUTE = "NO_ROUTE"
    CONFLICT = "CONFLICT"


class NotificationDeliveryResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    channel_id: ChannelId
    idempotency_key: str
    status: NotificationDeliveryStatus
    attempts: int = Field(ge=0, strict=True)
    completed_at: AwareDateTime
    provider_reference: str | None = None
    failure_code: str | None = None


class NotificationDispatchResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    alert_id: str
    status: NotificationDispatchStatus
    deliveries: tuple[NotificationDeliveryResult, ...] = Field(
        default_factory=tuple
    )
    completed_at: AwareDateTime
    idempotent_replay: bool = False
    failure_code: str | None = None
