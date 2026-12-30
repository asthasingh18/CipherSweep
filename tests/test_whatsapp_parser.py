
import pytest

from src.ingestion.whatsapp_parser import WhatsAppParser


def test_parse_single_message():
    parser = WhatsAppParser()

    messages = parser.parse_text(
        "30/12/26, 10:30 - Astha: Hello!"
    )

    assert len(messages) == 1
    assert messages[0].sender == "Astha"
    assert messages[0].content == "Hello!"


def test_parse_multiple_messages():
    parser = WhatsAppParser()

    messages = parser.parse_text(
        "30/12/26, 10:30 - Astha: Hello!\n"
        "30/12/26, 10:31 - Rahul: Hi!"
    )

    assert len(messages) == 2
    assert messages[1].sender == "Rahul"


def test_parse_multiline_message():
    parser = WhatsAppParser()

    messages = parser.parse_text(
        "30/12/26, 10:30 - Astha: Hello\n"
        "How are you?"
    )

    assert messages[0].content == "Hello\nHow are you?"


def test_parse_system_message():
    parser = WhatsAppParser()

    messages = parser.parse_text(
        "30/12/26, 10:30 - Messages and calls are end-to-end encrypted."
    )

    assert len(messages) == 1
    assert messages[0].is_system_message is True
    assert messages[0].sender is None


def test_parse_bracket_timestamp():
    parser = WhatsAppParser()

    messages = parser.parse_text(
        "[30/12/26, 10:30:00] Astha: Hello!"
    )

    assert len(messages) == 1
    assert messages[0].sender == "Astha"


def test_missing_file():
    parser = WhatsAppParser()

    with pytest.raises(FileNotFoundError):
        parser.parse_file("missing_chat.txt")
