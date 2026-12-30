
import pytest

from src.privacy.presidio_engine import PresidioPIIRedactor


@pytest.fixture(scope="module")
def redactor():
    return PresidioPIIRedactor()


def test_person_name_redaction(redactor):
    text = "Rahul Sharma sent me the assignment."

    result = redactor.redact(text)

    assert "Rahul Sharma" not in result
    assert "<PERSON>" in result


def test_location_redaction(redactor):
    text = "I live in Mumbai."

    result = redactor.redact(text)

    assert "Mumbai" not in result
    assert "<LOCATION>" in result


def test_normal_text_preserved(redactor):
    text = "Please send me the assignment tomorrow."

    result = redactor.redact(text)

    assert result == text


def test_non_string_input(redactor):
    with pytest.raises(TypeError):
        redactor.redact(123)


def test_empty_text(redactor):
    assert redactor.redact("") == ""


