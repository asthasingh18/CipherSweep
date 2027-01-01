from dataclasses import dataclass

from src.classification.ollama_client import OllamaClassifier
from src.classification.schemas import ClassificationResult
from src.privacy.privacy_pipeline import PrivacyPipeline
from src.safety.guardrails import (
    MessageSafetyMetadata,
    SafetyDecision,
    SafetyGuardrails,
)


class ClassificationPipelineError(Exception):
    """Raised when the classification pipeline cannot complete safely."""


@dataclass(frozen=True)
class PipelineResult:
    scrubbed_text: str
    classification: ClassificationResult
    safety_decision: SafetyDecision
    redaction_count: int


class ClassificationPipeline:

    def __init__(
        self,
        privacy_pipeline=None,
        classifier=None,
        guardrails=None,
    ):
        self.privacy_pipeline = (
            privacy_pipeline
            if privacy_pipeline is not None
            else PrivacyPipeline()
        )
        self.classifier = (
            classifier
            if classifier is not None
            else OllamaClassifier()
        )
        self.guardrails = (
            guardrails
            if guardrails is not None
            else SafetyGuardrails()
        )

    def classify(
        self,
        original_text: str,
        metadata: MessageSafetyMetadata | None = None,
    ) -> PipelineResult:

        if not isinstance(original_text, str):
            raise TypeError("Message must be a string")

        if not original_text.strip():
            raise ValueError("Message cannot be empty")

        if metadata is None:
            metadata = MessageSafetyMetadata()

        if not isinstance(metadata, MessageSafetyMetadata):
            raise TypeError("Invalid safety metadata")

        try:
            # Step 1: Redact sensitive data locally.
            privacy_result = self.privacy_pipeline.scrub(
                original_text
            )

            if not isinstance(privacy_result.scrubbed_text, str):
                raise ValueError("Invalid privacy output")

            if not privacy_result.scrubbed_text.strip():
                raise ValueError("Scrubbed message is empty")

            if (
                type(privacy_result.redaction_count) is not int
                or privacy_result.redaction_count < 0
            ):
                raise ValueError("Invalid redaction count")

            scrubbed_text = privacy_result.scrubbed_text

            # Step 2: Only scrubbed text reaches the classifier.
            classification = self.classifier.classify(
                scrubbed_text
            )

            if not isinstance(classification, ClassificationResult):
                raise ValueError("Invalid classification result")

            # Step 3: Apply deterministic safety rules locally.
            safety_decision = self.guardrails.evaluate(
                message_text=scrubbed_text,
                classification=classification,
                metadata=metadata,
            )

            if not isinstance(safety_decision, SafetyDecision):
                raise ValueError("Invalid safety decision")

            if type(safety_decision.eligible_for_review) is not bool:
                raise ValueError("Invalid safety decision status")

            # Step 4: Return advisory information only.
            return PipelineResult(
                scrubbed_text=scrubbed_text,
                classification=classification,
                safety_decision=safety_decision,
                redaction_count=privacy_result.redaction_count,
            )

        except Exception:
            raise ClassificationPipelineError(
                "Classification failed safely. "
                "Message was not made eligible for review."
            ) from None
