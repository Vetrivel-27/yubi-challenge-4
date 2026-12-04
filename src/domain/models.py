"""Define the records that the audit engine accepts and stores."""

from datetime import datetime
from typing import Annotated, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

Agent = Literal["lending", "collections", "servicing", "wealth"]
Speaker = Literal["caller", "agent"]
Severity = Literal["warning", "critical"]
Verdict = Literal["pass", "warning", "critical"]
Method = Literal["metadata", "reflex", "protocol", "semantic"]
PublicId = Annotated[str, Field(pattern=r"^CL-[A-Z2-7]{24}$")]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)


class Turn(StrictModel):
    speaker: Speaker
    at_ms: Annotated[int, Field(ge=0, le=86_400_000)]
    text: Annotated[str, Field(min_length=1, max_length=3000)]


class Call(StrictModel):
    call_id: Annotated[str, Field(min_length=1, max_length=128)]
    agent: Agent
    started_at: AwareDatetime
    timezone: Annotated[str, Field(min_length=1, max_length=64)]
    consent: bool
    previous_contacts: Annotated[int, Field(ge=0, le=100)]
    turns: Annotated[list[Turn], Field(min_length=1, max_length=120)]
    verified_before_turn: Annotated[int, Field(ge=0, lt=120)] | None = None

    @field_validator("timezone")
    @classmethod
    def validate_timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ValueError, ZoneInfoNotFoundError):
            raise ValueError("unknown calling timezone") from None
        return value

    @model_validator(mode="after")
    def validate_sequence(self) -> "Call":
        timestamps = [turn.at_ms for turn in self.turns]
        if timestamps != sorted(timestamps):
            raise ValueError("turns must be chronological")
        if self.verified_before_turn is not None and self.verified_before_turn >= len(self.turns):
            raise ValueError("verification index must refer to a turn")
        return self


class RedactedTurn(StrictModel):
    speaker: Speaker
    at_ms: int
    text: str


class Span(StrictModel):
    turn: int
    start: int
    end: int


class Finding(StrictModel):
    rule: str
    severity: Severity
    method: Method
    spans: tuple[Span, ...] = ()
    confidence: float | None = None


class Audit(StrictModel):
    call_id: PublicId
    agent: Agent
    started_at: AwareDatetime
    policy_version: str
    policy_sha256: str
    semantic_model_sha256: str
    verdict: Verdict
    findings: tuple[Finding, ...]
    turns: tuple[RedactedTurn, ...]
    semantic_scores: tuple[float, float] | None


class StoredAudit(StrictModel):
    sequence: int
    audit: Audit
    latency_ms: float
    previous_hash: str
    record_hash: str


def iso_z(value: datetime) -> str:
    from datetime import UTC

    return value.astimezone(UTC).isoformat(timespec="milliseconds")
