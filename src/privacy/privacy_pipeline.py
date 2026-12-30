from dataclasses import dataclass

from src.privacy.pii_scrubber import PIIScrubber
from src.privacy.presidio_engine import PresidioPIIRedactor


@dataclass(frozen=True)
class PrivacyResult:
    scrubbed_text: str
    redaction_count: int


class PrivacyPipeline:

    def __init__(self):
        self.regex_scrubber = PIIScrubber()
        self.presidio_redactor = PresidioPIIRedactor()

    def scrub(self, text: str) -> PrivacyResult:

        if not isinstance(text, str):
            raise TypeError("Input must be a string")

        if not text.strip():
            raise ValueError("Input message cannot be empty")

        # First: redact common and Indian-specific identifiers.
        regex_result = self.regex_scrubber.scrub(text)

        scrubbed_regex_text = regex_result.scrubbed_text
        regex_count = regex_result.redaction_count

        if not isinstance(scrubbed_regex_text, str):
            raise RuntimeError("Regex scrubber returned invalid text")

        if type(regex_count) is not int or regex_count < 0:
            raise RuntimeError("Regex scrubber returned invalid count")

        # Second: detect additional entities locally.
        presidio_result = self.presidio_redactor.redact(
            scrubbed_regex_text
        )

        if not isinstance(presidio_result, str):
            raise RuntimeError("Presidio returned invalid text")

        if not presidio_result.strip():
            raise RuntimeError("Presidio returned empty text")

        # Count only newly introduced Presidio placeholders.
        entity_placeholders = ("<PERSON>", "<LOCATION>")

        presidio_count = sum(
            presidio_result.count(placeholder)
            - scrubbed_regex_text.count(placeholder)
            for placeholder in entity_placeholders
        )

        if presidio_count < 0:
            raise RuntimeError("Invalid Presidio redaction count")

        return PrivacyResult(
            scrubbed_text=presidio_result,
            redaction_count=regex_count + presidio_count,
        )
