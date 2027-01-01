from datetime import datetime, timezone
from typing import Literal
from uuid import UUID, uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    model_validator,
)

from src.classification.categories import MessageCategory


class AuditEvent(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    event_id: UUID = Field(default_factory=uuid4)
    schema_version: int = Field(default=1, ge=1)
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    event_type: Literal["review_decision"] = "review_decision"
    review_reference: UUID = Field(default_factory=uuid4)
    decision: Literal["approved", "rejected"]
    category: MessageCategory
    confidence: float = Field(ge=0.0, le=1.0)
    eligible_for_review: StrictBool

    @model_validator(mode="after")
    def validate_decision_eligibility(self):
        if self.decision == "approved" and not self.eligible_for_review:
            raise ValueError("Ineligible records cannot be approved")
        return self

    @model_validator(mode="after")
    def normalize_timestamp(self):
        if (
            self.timestamp.tzinfo is None
            or self.timestamp.utcoffset() is None
        ):
            raise ValueError("Audit timestamp must be timezone-aware")

        object.__setattr__(
            self,
            "timestamp",
            self.timestamp.astimezone(timezone.utc),
        )
        return self
