
import re
from dataclasses import dataclass


@dataclass
class RedactionResult:
    original_text: str
    scrubbed_text: str
    redaction_count: int


class PIIScrubber:

    PATTERNS = {
        "EMAIL": re.compile(
            r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
        ),

        "UPI_ID": re.compile(
            r"\b[a-zA-Z0-9._-]+@[a-zA-Z]{2,}(?![a-zA-Z0-9.-])"
        ),

        "BANK_ACCOUNT": re.compile(
            r"\b(?:account|a/c)\s*(?:number|no\.?)?\s*[:#-]?\s*\d{9,18}\b",
            re.IGNORECASE
        ),

        "PHONE_NUMBER": re.compile(
            r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)"
        ),
    }

    OTP_PATTERN = re.compile(
        r"(\b(?:otp|one[- ]time password|verification code|"
        r"security code|authentication code|passcode)\b"
        r"\s*(?:is|:|-)?\s*)(\d{4,8})\b",
        re.IGNORECASE
    )

    def scrub(self, text: str) -> RedactionResult:

        if not isinstance(text, str):
            raise TypeError("Input must be a string")

        scrubbed_text = text
        total_redactions = 0

        priority = [
            "EMAIL",
            "UPI_ID",
            "BANK_ACCOUNT",
            "PHONE_NUMBER",
        ]

        for category in priority:

            pattern = self.PATTERNS[category]

            scrubbed_text, count = pattern.subn(
                f"<{category}>",
                scrubbed_text
            )

            total_redactions += count

        scrubbed_text, otp_count = self.OTP_PATTERN.subn(
            lambda match: match.group(1) + "<OTP>",
            scrubbed_text
        )

        total_redactions += otp_count

        return RedactionResult(
            original_text=text,
            scrubbed_text=scrubbed_text,
            redaction_count=total_redactions
        )
