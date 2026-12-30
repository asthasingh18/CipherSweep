
import re

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider


class PresidioPIIRedactor:

    ENTITIES = ["PERSON", "LOCATION"]

    PLACEHOLDER_PATTERN = re.compile(
        r"<[A-Z][A-Z0-9_]*>"
    )

    def __init__(self):

        configuration = {
            "nlp_engine_name": "spacy",
            "models": [
                {
                    "lang_code": "en",
                    "model_name": "en_core_web_sm",
                }
            ],
        }

        provider = NlpEngineProvider(
            nlp_configuration=configuration
        )

        self.analyzer = AnalyzerEngine(
            nlp_engine=provider.create_engine(),
            supported_languages=["en"],
        )

    def redact(self, text: str) -> str:

        if not isinstance(text, str):
            raise TypeError("Input must be a string")

        try:
            # Identify existing placeholders and exclude them
            # from Presidio analysis.
            protected_spans = [
                match.span()
                for match in self.PLACEHOLDER_PATTERN.finditer(text)
            ]

            results = self.analyzer.analyze(
                text=text,
                entities=self.ENTITIES,
                language="en",
            )

            # Keep only detections that do not overlap
            # existing placeholders.
            safe_results = [
                result
                for result in results
                if not any(
                    result.start < end and result.end > start
                    for start, end in protected_spans
                )
            ]

            # Apply replacements from right to left so that
            # earlier character offsets remain valid.
            redacted_text = text

            for result in sorted(
                safe_results,
                key=lambda item: item.start,
                reverse=True
            ):
                redacted_text = (
                    redacted_text[:result.start]
                    + f"<{result.entity_type}>"
                    + redacted_text[result.end:]
                )

            return redacted_text

        except Exception as exc:
            raise RuntimeError(
                "Presidio redaction failed. "
                "Message must not proceed to AI classification."
            ) from exc
