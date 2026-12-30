
from dataclasses import dataclass

from src.privacy.pii_scrubber import PIIScrubber
from src.privacy.presidio_engine import PresidioPIIRedactor


@dataclass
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

        # First: redact Indian-specific and common identifiers.
        regex_result = self.regex_scrubber.scrub(text)

        # Second: detect additional entities in the scrubbed text.
        presidio_result = self.presidio_redactor.redact(
            regex_result.scrubbed_text
        )

        presidio_count = (
            presidio_result.count("<PERSON>")
            + presidio_result.count("<LOCATION>")
        )

        return PrivacyResult(
            scrubbed_text=presidio_result,
            redaction_count=(
                regex_result.redaction_count + presidio_count
            )
        )
