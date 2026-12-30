import pytest

from src.privacy.pii_scrubber import PIIScrubber


def test_phone_number_redaction():
    result = PIIScrubber().scrub("Call me at 9876543210")

    assert "<PHONE_NUMBER>" in result.scrubbed_text
    assert "9876543210" not in result.scrubbed_text


def test_upi_redaction():
    result = PIIScrubber().scrub(
        "Payment sent to astha@okaxis"
    )

    assert "<UPI_ID>" in result.scrubbed_text


def test_email_redaction():
    result = PIIScrubber().scrub(
        "Contact test@example.com"
    )

    assert "<EMAIL>" in result.scrubbed_text
    assert "test@example.com" not in result.scrubbed_text


def test_otp_redaction():
    result = PIIScrubber().scrub(
        "Your OTP is 123456"
    )

    assert "Your OTP is <OTP>" == result.scrubbed_text


def test_verification_code_redaction():
    result = PIIScrubber().scrub(
        "Verification code: 7291"
    )

    assert "<OTP>" in result.scrubbed_text


def test_ordinary_number_preserved():
    result = PIIScrubber().scrub(
        "Your order number is 482913 and the year is 2026"
    )

    assert result.scrubbed_text == (
        "Your order number is 482913 and the year is 2026"
    )


def test_bank_account_redaction():
    result = PIIScrubber().scrub(
        "Account number 123456789012"
    )

    assert "<BANK_ACCOUNT>" in result.scrubbed_text


def test_normal_text_preserved():
    result = PIIScrubber().scrub(
        "Hello, how are you?"
    )

    assert result.scrubbed_text == "Hello, how are you?"
    assert result.redaction_count == 0


def test_multiple_redactions():
    result = PIIScrubber().scrub(
        "Call 9876543210 or email test@example.com"
    )

    assert result.redaction_count == 2


def test_empty_message():
    result = PIIScrubber().scrub("")

    assert result.scrubbed_text == ""
    assert result.redaction_count == 0


def test_non_string_input():
    with pytest.raises(TypeError):
        PIIScrubber().scrub(123456)