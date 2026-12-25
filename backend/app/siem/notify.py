"""Messages to the address that the administrator chose, such as a chat webhook."""

import logging
import time
from typing import Any

import httpx

from app.core.config import IntelSettings
from app.siem.alerts import Alert
from app.siem.schema import SEVERITIES

logger = logging.getLogger("notify")


class Notifier:
    """Posts new alerts as JSON to one address that the administrator chose."""

    def __init__(
        self, settings: IntelSettings, transport: httpx.BaseTransport | None = None
    ) -> None:
        self.url = settings.alert_webhook_url.get_secret_value()
        self.lowest = SEVERITIES.index(settings.alert_webhook_min_severity)
        self.public_url = settings.public_url.rstrip("/")
        self._client = httpx.Client(timeout=10, transport=transport, follow_redirects=False)

    def send(self, alert: Alert) -> bool:
        if not self.url or SEVERITIES.index(alert.severity) < self.lowest:
            return False
        link = f"{self.public_url}/alerts/{alert.id}"
        body = {
            "text": f"[{alert.severity}] {alert.title} {link}",
            "alert": {
                "id": str(alert.id), "title": alert.title, "severity": alert.severity,
                "rule": alert.rule_name, "first_seen": alert.first_seen.isoformat(),
                "last_seen": alert.last_seen.isoformat(), "event_count": alert.event_count,
                "mitre": alert.mitre, "link": link,
            },
        }  # fmt: skip
        return self._post(body, str(alert.id))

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
