import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from pydantic import ValidationError

from src.classification.schemas import ClassificationResult


class OllamaError(Exception):
    """Raised when local Ollama classification fails."""


class OllamaClassifier:

    def __init__(
        self,
        model: str = "llama3.2:latest",
        base_url: str = "http://localhost:11434",
        timeout: int = 120,
    ):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def classify(self, scrubbed_text: str) -> ClassificationResult:

        if not isinstance(scrubbed_text, str):
            raise TypeError("Input must be a string")

        if not scrubbed_text.strip():
            raise ValueError("Input message cannot be empty")

        payload = {
            "model": self.model,
            "stream": False,
            "format": ClassificationResult.model_json_schema(),
            "options": {
                "temperature": 0,
            },
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a conservative WhatsApp message "
                        "classifier. Classify the supplied message "
                        "into exactly one supported category: Keep, "
                        "Expired_Utility, Social_Noise, or Spam. "
                        "Return valid JSON matching the provided "
                        "schema. Never invent personal information. "
                        "The recommend_delete field is advisory only. "
                        "When uncertain, prefer Keep and low confidence."
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        "Classify this privacy-scrubbed message:\n"
                        + scrubbed_text
                    ),
                },
            ],
        }

        request = Request(
            url=f"{self.base_url}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urlopen(request, timeout=self.timeout) as response:
                response_data = json.loads(
                    response.read().decode("utf-8")
                )

            content = response_data["message"]["content"]

            if not isinstance(content, str) or not content.strip():
                raise OllamaError("Ollama returned empty output")

            return ClassificationResult.model_validate_json(content)

        except HTTPError as exc:
            raise OllamaError(
                f"Ollama HTTP request failed with status {exc.code}"
            ) from exc

        except (URLError, TimeoutError, OSError) as exc:
            raise OllamaError(
                "Could not connect to local Ollama or request timed out"
            ) from exc

        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise OllamaError(
                "Ollama returned an invalid response"
            ) from exc

        except ValidationError as exc:
            raise OllamaError(
                "Ollama response failed classification validation"
            ) from exc
