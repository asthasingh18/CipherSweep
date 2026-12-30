
import pytest

from src.privacy.privacy_pipeline import PrivacyPipeline


@pytest.fixture(scope="module")
def pipeline():
    return PrivacyPipeline()


def test_combined_pii_redaction(pipeline):
    text = (
        "Rahul Sharma can be contacted at "
        "9876543210."
    )

    result = pipeline.scrub(text)

    assert "9876543210" not in result.scrubbed_text
    assert "<PHONE_NUMBER>" in result.scrubbed_text
    assert "Rahul Sharma" not in result.scrubbed_text


def test_email_and_otp_redaction(pipeline):
    text = (
        "Email test@example.com. "
        "Your OTP is 123456."
    )

    result = pipeline.scrub(text)

    assert "test@example.com" not in result.scrubbed_text
    assert "123456" not in result.scrubbed_text
    assert "<EMAIL>" in result.scrubbed_text
    assert "<OTP>" in result.scrubbed_text


def test_original_text_not_in_result(pipeline):
    text = "My number is 9876543210."

    result = pipeline.scrub(text)

    assert not hasattr(result, "original_text")
    assert "9876543210" not in result.scrubbed_text


def test_normal_message_preserved(pipeline):
    text = "Let's meet tomorrow for the project."

    result = pipeline.scrub(text)

    assert result.scrubbed_text == text


def test_invalid_input(pipeline):
    with pytest.raises(TypeError):
        pipeline.scrub(123456)

def test_upi_redaction(pipeline):
    result = pipeline.scrub("Send payment to astha@upi")

    assert "astha@upi" not in result.scrubbed_text
    assert "<UPI_ID>" in result.scrubbed_text


def test_bank_account_redaction(pipeline):
    result = pipeline.scrub(
        "My account number is 123456789012"
    )

    assert "123456789012" not in result.scrubbed_text
    assert "<BANK_ACCOUNT>" in result.scrubbed_text


def test_existing_placeholders_are_preserved(pipeline):
    text = "Contact me at 9876543210"

    result = pipeline.scrub(text)

    assert "<PHONE_NUMBER>" in result.scrubbed_text
    assert "<<PERSON>>" not in result.scrubbed_text
    assert "<<LOCATION>>" not in result.scrubbed_text


def test_presidio_failure_blocks_pipeline(pipeline, monkeypatch):
    def fail(_text):
        raise RuntimeError("Presidio redaction failed")

    monkeypatch.setattr(
        pipeline.presidio_redactor,
        "redact",
        fail
    )

    with pytest.raises(RuntimeError):
        pipeline.scrub("My phone number is 9876543210")
