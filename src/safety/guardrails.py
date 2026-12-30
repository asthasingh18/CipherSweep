from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from src.classification.schemas import ClassificationResult
from src.classification.categories import MessageCategory
from src.safety.rules import (
    CRITICAL_KEYWORDS,
    MIN_REVIEW_CONFIDENCE,
    RECENT_OTP_WINDOW_MINUTES,
)


@dataclass(frozen=True)
class MessageSafetyMetadata:
    sender_is_protected: bool = False
    conversation_is_pinned: bool = False
    has_important_attachment: bool = False
    contains_recent_otp: bool = False

    def __post_init__(self):
        fields = (
            self.sender_is_protected,
            self.conversation_is_pinned,
            self.has_important_attachment,
            self.contains_recent_otp,
        )

        if any(type(value) is not bool for value in fields):
            raise TypeError("Safety metadata fields must be booleans")


@dataclass(frozen=True)
class SafetyDecision:
    eligible_for_review: bool
    reason: str


class SafetyGuardrails:

    def evaluate(
        self,
        message_text: str,
        classification: ClassificationResult,
        metadata: MessageSafetyMetadata,
    ) -> SafetyDecision:

        if not isinstance(message_text, str):
            raise TypeError("Message text must be a string")

        if not isinstance(classification, ClassificationResult):
            raise TypeError("Invalid classification result")

        if not isinstance(metadata, MessageSafetyMetadata):
            raise TypeError("Invalid safety metadata")

        if classification.category == MessageCategory.KEEP:
            return SafetyDecision(False, "Keep category is protected")

        if metadata.sender_is_protected:
            return SafetyDecision(False, "Protected contact")

        if metadata.conversation_is_pinned:
            return SafetyDecision(False, "Pinned conversation")

        if metadata.has_important_attachment:
            return SafetyDecision(False, "Important attachment")

        if metadata.contains_recent_otp:
            return SafetyDecision(False, "Recent OTP")

        normalized_text = message_text.casefold()

        for keyword in CRITICAL_KEYWORDS:
            if keyword in normalized_text:
                return SafetyDecision(
                    False,
                    f"Critical keyword: {keyword}",
                )

        if classification.confidence < MIN_REVIEW_CONFIDENCE:
            return SafetyDecision(
                False,
                "Confidence below review threshold",
            )

        if not classification.recommend_delete:
            return SafetyDecision(
                False,
                "AI did not recommend cleanup",
            )

        return SafetyDecision(
            True,
            "Eligible for human review",
        )
