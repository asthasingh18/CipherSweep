
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional


@dataclass
class WhatsAppMessage:
    timestamp: Optional[datetime]
    sender: Optional[str]
    content: str
    is_system_message: bool = False


class WhatsAppParser:

    # Supports common WhatsApp export formats:
    # 30/12/26, 10:30 - Name: Message
    # [30/12/26, 10:30:00] Name: Message

    MESSAGE_PATTERNS = [
        re.compile(
            r"^(\d{1,2}/\d{1,2}/\d{2,4}),\s*"
            r"(\d{1,2}:\d{2}(?::\d{2})?)\s+-\s+"
            r"(.*)$"
        ),
        re.compile(
            r"^\[(\d{1,2}/\d{1,2}/\d{2,4}),\s*"
            r"(\d{1,2}:\d{2}(?::\d{2})?)\]\s+"
            r"(.*)$"
        ),
    ]

    DATE_FORMATS = [
        "%d/%m/%y %H:%M",
        "%d/%m/%Y %H:%M",
        "%d/%m/%y %H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
        "%m/%d/%y %H:%M",
        "%m/%d/%Y %H:%M",
        "%m/%d/%y %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
    ]

    def __init__(self):
        self.messages = []

    def _parse_timestamp(self, date_str, time_str):
        timestamp_str = f"{date_str} {time_str}"

        for date_format in self.DATE_FORMATS:
            try:
                return datetime.strptime(
                    timestamp_str,
                    date_format
                )
            except ValueError:
                continue

        return None

    def parse_text(self, text: str):
        self.messages = []
        current_message = None

        for line in text.splitlines():

            matched = None

            for pattern in self.MESSAGE_PATTERNS:
                matched = pattern.match(line)
                if matched:
                    break

            if matched:
                if current_message:
                    self.messages.append(current_message)

                date_str = matched.group(1)
                time_str = matched.group(2)
                body = matched.group(3)

                timestamp = self._parse_timestamp(
                    date_str,
                    time_str
                )

                if ": " in body:
                    sender, content = body.split(": ", 1)

                    current_message = WhatsAppMessage(
                        timestamp=timestamp,
                        sender=sender,
                        content=content
                    )
                else:
                    current_message = WhatsAppMessage(
                        timestamp=timestamp,
                        sender=None,
                        content=body,
                        is_system_message=True
                    )

            elif current_message:
                current_message.content += "\n" + line

        if current_message:
            self.messages.append(current_message)

        return self.messages

    def parse_file(self, file_path: str):
        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(
                f"Chat export not found: {path}"
            )

        text = path.read_text(encoding="utf-8-sig")

        return self.parse_text(text)

