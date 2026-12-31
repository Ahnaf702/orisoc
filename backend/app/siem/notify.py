"""Messages to the address that the administrator chose, such as a chat webhook."""

import logging
import time
from typing import Any

import httpx

from app.core.config import IntelSettings

logger = logging.getLogger("notify")


class Notifier:
    """Posts to one address that the administrator chose. Messages about alerts and log sources
    wait in a queue instead, see app/siem/delivery.py."""

    def __init__(
        self, settings: IntelSettings, transport: httpx.BaseTransport | None = None
    ) -> None:
        self.url = settings.alert_webhook_url.get_secret_value()
        self._client = httpx.Client(timeout=10, transport=transport, follow_redirects=False)

    def message(self, text: str) -> bool:
        """A sentence from a person or a report, to the same address."""
        return bool(self.url) and self._post({"text": text}, "message")

    def _post(self, body: dict[str, Any], what: str) -> bool:
        problem = ""
        for attempt in range(3):
            try:
                response = self._client.post(self.url, json=body)
                if response.status_code < 300:
                    return True
                problem = f"HTTP {response.status_code}"
            except httpx.HTTPError as exc:
                problem = type(exc).__name__
            time.sleep(attempt)
        # The address can hold a secret, so it is not logged.
        logger.error("webhook_failed", extra={"about": what, "problem": problem})
        return False
