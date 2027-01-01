from dataclasses import dataclass
from typing import Optional

from src.ingestion.whatsapp_parser import WhatsAppParser
from src.pipeline.classification_pipeline import ClassificationPipeline


@dataclass(frozen=True)
class ReviewRecord:
    message_id: str
    timestamp: Optional[str]
    scrubbed_preview: str
    category: str
    confidence: float
    classification_reason: str
    recommend_delete: bool
    eligible_for_review: bool
    safety_reason: str
    redaction_count: int
    status: str


class ReviewService:

    def __init__(self, pipeline=None):
        self.pipeline = pipeline or ClassificationPipeline()

    def process_export(self, export_text: str) -> list[ReviewRecord]:
        if not isinstance(export_text, str):
            raise TypeError("Export content must be text")

        if not export_text.strip():
            raise ValueError("Export content cannot be empty")

        parser = WhatsAppParser()
        messages = parser.parse_text(export_text)

        records = []

        for index, message in enumerate(messages, start=1):
            if not message.content.strip():
                continue

            timestamp = (
                message.timestamp.isoformat()
                if message.timestamp
                else None
            )

            try:
                result = self.pipeline.classify(message.content)

                eligible = result.safety_decision.eligible_for_review

                records.append(
                    ReviewRecord(
                        message_id=f"message-{index}",
                        timestamp=timestamp,
                        scrubbed_preview=result.scrubbed_text,
                        category=result.classification.category.value,
                        confidence=result.classification.confidence,
                        classification_reason=result.classification.reason,
                        recommend_delete=result.classification.recommend_delete,
                        eligible_for_review=eligible,
                        safety_reason=result.safety_decision.reason,
                        redaction_count=result.redaction_count,
                        status="pending" if eligible else "protected",
                    )
                )

            except Exception:
                # Never expose original message content after a failure.
                records.append(
                    ReviewRecord(
                        message_id=f"message-{index}",
                        timestamp=timestamp,
                        scrubbed_preview="[Preview unavailable: safety check failed]",
                        category="Unavailable",
                        confidence=0.0,
                        classification_reason="Classification unavailable",
                        recommend_delete=False,
                        eligible_for_review=False,
                        safety_reason="Blocked because processing failed safely",
                        redaction_count=0,
                        status="blocked",
                    )
                )

        return records
