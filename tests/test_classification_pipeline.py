import pytest

from src.classification.schemas import ClassificationResult
from src.pipeline.classification_pipeline import (
    ClassificationPipeline,
    ClassificationPipelineError,
)
from src.privacy.privacy_pipeline import PrivacyResult
from src.safety.guardrails import (
    MessageSafetyMetadata,
    SafetyDecision,
)


class FakePrivacyPipeline:

    def __init__(self, scrubbed_text="Promotional offer"):
        self.scrubbed_text = scrubbed_text
        self.received_text = None

    def scrub(self, text):
        self.received_text = text
        return PrivacyResult(
            scrubbed_text=self.scrubbed_text,
            redaction_count=1,
        )


class FakeClassifier:

    def __init__(self, result=None):
        self.result = result or ClassificationResult(
            category="Spam",
            confidence=0.95,
            reason="Unsolicited promotion.",
            recommend_delete=True,
        )
        self.received_text = None

    def classify(self, text):
        self.received_text = text
        return self.result


class FakeGuardrails:

    def __init__(self):
        self.received_text = None

    def evaluate(self, message_text, classification, metadata):
        self.received_text = message_text

        if metadata.sender_is_protected:
            return SafetyDecision(False, "Protected contact")

        if classification.confidence < 0.85:
            return SafetyDecision(False, "Confidence below review threshold")

        if not classification.recommend_delete:
            return SafetyDecision(False, "AI did not recommend cleanup")

        return SafetyDecision(True, "Eligible for human review")


def create_pipeline(
    scrubbed_text="Promotional offer",
    classification=None,
):
    privacy = FakePrivacyPipeline(scrubbed_text)
    classifier = FakeClassifier(classification)
    guardrails = FakeGuardrails()

    pipeline = ClassificationPipeline(
        privacy_pipeline=privacy,
        classifier=classifier,
        guardrails=guardrails,
    )

    return pipeline, privacy, classifier, guardrails


def test_successful_end_to_end_classification():
    pipeline, _, _, _ = create_pipeline()

    result = pipeline.classify("Promotional offer")

    assert result.classification.category == "Spam"
    assert result.safety_decision.eligible_for_review is True
    assert result.redaction_count == 1


def test_only_scrubbed_text_reaches_classifier():
    pipeline, _, classifier, _ = create_pipeline(
        scrubbed_text="Your OTP is <OTP>"
    )

    pipeline.classify("Your OTP is 123456")

    assert classifier.received_text == "Your OTP is <OTP>"
    assert "123456" not in classifier.received_text


def test_original_text_does_not_reach_guardrails():
    pipeline, _, _, guardrails = create_pipeline(
        scrubbed_text="Contact <PERSON> at <EMAIL>"
    )

    pipeline.classify("Contact John at john@example.com")

    assert guardrails.received_text == (
        "Contact <PERSON> at <EMAIL>"
    )
    assert "John" not in guardrails.received_text
    assert "john@example.com" not in guardrails.received_text


def test_privacy_failure_stops_classification():
    class FailingPrivacy:

        def scrub(self, text):
            raise RuntimeError("Redaction failed")

    classifier = FakeClassifier()

    pipeline = ClassificationPipeline(
        privacy_pipeline=FailingPrivacy(),
        classifier=classifier,
        guardrails=FakeGuardrails(),
    )

    with pytest.raises(ClassificationPipelineError):
        pipeline.classify("Sensitive message")

    assert classifier.received_text is None


def test_classifier_failure_stops_pipeline():
    class FailingClassifier:

        def classify(self, text):
            raise RuntimeError("Ollama unavailable")

    pipeline = ClassificationPipeline(
        privacy_pipeline=FakePrivacyPipeline(),
        classifier=FailingClassifier(),
        guardrails=FakeGuardrails(),
    )

    with pytest.raises(ClassificationPipelineError):
        pipeline.classify("Promotional offer")


def test_invalid_classification_result_fails_closed():
    class InvalidClassifier:

        def classify(self, text):
            return {"category": "Spam"}

    pipeline = ClassificationPipeline(
        privacy_pipeline=FakePrivacyPipeline(),
        classifier=InvalidClassifier(),
        guardrails=FakeGuardrails(),
    )

    with pytest.raises(ClassificationPipelineError):
        pipeline.classify("Promotional offer")


def test_protected_contact_is_not_review_eligible():
    pipeline, _, _, _ = create_pipeline()

    metadata = MessageSafetyMetadata(
        sender_is_protected=True
    )

    result = pipeline.classify(
        "Promotional offer",
        metadata,
    )

    assert result.safety_decision.eligible_for_review is False
    assert result.safety_decision.reason == "Protected contact"


def test_keep_classification_is_not_review_eligible():
    classification = ClassificationResult(
        category="Keep",
        confidence=0.99,
        reason="Personal message.",
        recommend_delete=False,
    )

    pipeline, _, _, _ = create_pipeline(
        classification=classification
    )

    result = pipeline.classify("Hello")

    assert result.safety_decision.eligible_for_review is False


def test_low_confidence_is_not_review_eligible():
    classification = ClassificationResult(
        category="Spam",
        confidence=0.70,
        reason="Uncertain classification.",
        recommend_delete=True,
    )

    pipeline, _, _, _ = create_pipeline(
        classification=classification
    )

    result = pipeline.classify("Possible spam")

    assert result.safety_decision.eligible_for_review is False
    assert result.safety_decision.reason == (
        "Confidence below review threshold"
    )


def test_invalid_input_is_rejected():
    pipeline, _, _, _ = create_pipeline()

    with pytest.raises(TypeError):
        pipeline.classify(None)


def test_empty_input_is_rejected():
    pipeline, _, _, _ = create_pipeline()

    with pytest.raises(ValueError):
        pipeline.classify("   ")

def test_malformed_privacy_result_fails_closed():
    class MalformedPrivacy:
        def scrub(self, text):
            return object()

    pipeline = ClassificationPipeline(
        privacy_pipeline=MalformedPrivacy(),
        classifier=FakeClassifier(),
        guardrails=FakeGuardrails(),
    )

    with pytest.raises(ClassificationPipelineError):
        pipeline.classify("Sensitive message")


@pytest.mark.parametrize("invalid_count", [-1, True, "1", 1.5])
def test_invalid_redaction_count_fails_closed(invalid_count):
    class InvalidCountPrivacy:
        def scrub(self, text):
            return PrivacyResult(
                scrubbed_text="Promotional offer",
                redaction_count=invalid_count,
            )

    pipeline = ClassificationPipeline(
        privacy_pipeline=InvalidCountPrivacy(),
        classifier=FakeClassifier(),
        guardrails=FakeGuardrails(),
    )

    with pytest.raises(ClassificationPipelineError):
        pipeline.classify("Sensitive message")


@pytest.mark.parametrize("invalid_text", [None, "", "   "])
def test_invalid_scrubbed_text_fails_closed(invalid_text):
    pipeline, _, classifier, _ = create_pipeline(
        scrubbed_text=invalid_text
    )

    with pytest.raises(ClassificationPipelineError):
        pipeline.classify("Sensitive message")

    assert classifier.received_text is None


def test_invalid_guardrail_result_fails_closed():
    class InvalidGuardrails:
        def evaluate(self, message_text, classification, metadata):
            return {"eligible_for_review": True}

    pipeline = ClassificationPipeline(
        privacy_pipeline=FakePrivacyPipeline(),
        classifier=FakeClassifier(),
        guardrails=InvalidGuardrails(),
    )

    with pytest.raises(ClassificationPipelineError):
        pipeline.classify("Promotional offer")


def test_invalid_safety_decision_status_fails_closed():
    class InvalidGuardrails:
        def evaluate(self, message_text, classification, metadata):
            return SafetyDecision(
                eligible_for_review="true",
                reason="Eligible for human review",
            )

    pipeline = ClassificationPipeline(
        privacy_pipeline=FakePrivacyPipeline(),
        classifier=FakeClassifier(),
        guardrails=InvalidGuardrails(),
    )

    with pytest.raises(ClassificationPipelineError):
        pipeline.classify("Promotional offer")

def test_multiple_sensitive_values_never_reach_classifier():
    original = (
        "Contact Rahul at rahul@example.com. "
        "Phone: 9876543210. OTP: 123456."
    )
    scrubbed = (
        "Contact <PERSON> at <EMAIL>. "
        "Phone: <PHONE_NUMBER>. OTP: <OTP>."
    )

    pipeline, _, classifier, _ = create_pipeline(
        scrubbed_text=scrubbed
    )

    result = pipeline.classify(original)

    assert classifier.received_text == scrubbed

    for sensitive_value in (
        "Rahul",
        "rahul@example.com",
        "9876543210",
        "123456",
    ):
        assert sensitive_value not in classifier.received_text

    assert result.redaction_count == 1


def test_original_message_is_not_stored_in_pipeline_result():
    original = "My private number is 9876543210."

    pipeline, _, _, _ = create_pipeline(
        scrubbed_text="My private number is <PHONE_NUMBER>."
    )

    result = pipeline.classify(original)
    result_text = repr(result)

    assert "9876543210" not in result_text


def test_sender_metadata_is_not_passed_to_classifier():
    class MetadataCheckingClassifier:
        def classify(self, text):
            assert isinstance(text, str)
            assert "sender_is_protected" not in text
            assert "conversation_is_pinned" not in text
            return ClassificationResult(
                category="Spam",
                confidence=0.95,
                reason="Promotional content.",
                recommend_delete=True,
            )

    pipeline = ClassificationPipeline(
        privacy_pipeline=FakePrivacyPipeline(),
        classifier=MetadataCheckingClassifier(),
        guardrails=FakeGuardrails(),
    )

    metadata = MessageSafetyMetadata(
        sender_is_protected=True,
        conversation_is_pinned=True,
    )

    result = pipeline.classify("Promotional offer", metadata)

    assert result.safety_decision.eligible_for_review is False
    assert result.safety_decision.reason == "Protected contact"

