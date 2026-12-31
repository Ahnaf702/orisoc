"""Messages about alerts, reports, cases and log sources, by mail or to a webhook.

A message is written to PostgreSQL first, and sent from there. So a receiver that is down delays
it, and everybody can see what was accepted, what waits and what failed.

"Accepted" means that the mail server or the webhook took the message. Nobody can promise more.
A message can arrive twice when a connection breaks at the wrong moment. Both have the same id.
"""

import json
import logging
import re
import smtplib
import ssl
from collections import defaultdict
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.core.config import IntelSettings, Severity
from app.core.errors import AppError, BadRequestError, ConflictError, NotFoundError
from app.core.postgres import Postgres
from app.services.credentials import CredentialService
from app.siem.alerts import Alert
from app.siem.schema import SEVERITIES

logger = logging.getLogger("delivery")

Topic = Literal["alert", "report", "case", "source", "platform"]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
Address = Annotated[
    str,
    StringConstraints(strip_whitespace=True, to_lower=True, max_length=254,
                      pattern=r"^[^@\s,;<>\"]+@[^@\s,;<>\"]+\.[^@\s,;<>\"]+$"),
]  # fmt: skip
# Minutes until the next attempt. After the last one the message counts as failed.
WAITS = (1, 2, 5, 15, 60, 180, 360, 720)
SEVERAL = 3  # more new alerts of one rule at once become one message
SERVER = "Webhook of the server"
KEEP_DAYS = 90


class ChannelInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Name
    kind: Literal["email", "webhook"]
    recipients: list[Address] = Field(default_factory=list, max_length=50)
    credential: str = Field(default="", max_length=100)  # holds the address of a webhook
    is_enabled: bool = True

    @model_validator(mode="after")
    def _complete(self) -> Self:
        if self.name == SERVER:
            raise ValueError("This name belongs to the settings of the server.")
        if self.kind == "email" and not self.recipients:
            raise ValueError("Enter at least one recipient.")
        if self.kind == "webhook" and not self.credential:
            raise ValueError("Choose the credential that holds the address of the webhook.")
        return self


class Channel(ChannelInput):
    id: UUID
    updated_by: str
    updated_at: datetime


class RouteInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    topic: Topic
    min_severity: Severity = "high"
    owner: str = Field(default="", max_length=254)
    after_minutes: int = Field(default=0, ge=0, le=1440)
    channel_id: UUID


class Route(RouteInput):
    id: UUID
    channel: str
    updated_by: str
    updated_at: datetime


class SilenceInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    topic: Literal["", "alert", "report", "case", "source", "platform"] = ""
    matching: str = Field(default="", max_length=200)
    reason: str = Field(min_length=3, max_length=500)
    starts_at: datetime
    ends_at: datetime

    @model_validator(mode="after")
    def _period(self) -> Self:
        if self.starts_at.tzinfo is None or self.ends_at.tzinfo is None:
            raise ValueError("The times need a time zone.")
        if self.ends_at <= self.starts_at:
            raise ValueError("The end has to be after the start.")
        if self.ends_at - self.starts_at > timedelta(days=31):
            raise ValueError("A maintenance period is at most 31 days long.")
        return self


class Silence(SilenceInput):
    id: UUID
    created_by: str


class Notification(BaseModel):
    id: UUID
    created_at: datetime
    topic: str
    channel: str
    severity: str
    subject: str
    status: Literal["queued", "sending", "accepted", "failed", "unknown", "silenced"]
    attempts: int
    next_try: datetime
    accepted_at: datetime | None
    problem: str


class UnclearError(AppError):
    """The connection broke after everything was sent, so the receiver may have it."""


_ROW = ("id, created_at, topic, channel, severity, subject, status, attempts, next_try, "
        "accepted_at, problem")  # fmt: skip


class DeliveryService:
    def __init__(
        self, pg: Postgres, settings: IntelSettings, transport: httpx.BaseTransport | None = None,
        smtp: Callable[..., Any] | None = None,
    ) -> None:  # fmt: skip
        self.pg = pg
        self.settings = settings
        self.public_url = settings.public_url.rstrip("/")
        self._credentials = CredentialService(pg, settings.credentials_key)
        self._client = httpx.Client(timeout=10, transport=transport, follow_redirects=False)
        self._smtp = smtp  # for tests

    # --- settings ----------------------------------------------------------------------------

    @property
    def has_mail(self) -> bool:
        return bool(self.settings.smtp_host and self.settings.smtp_from)

    def channels(self) -> list[Channel]:
        rows = self.pg.all(
            "SELECT id, name, kind, recipients, credential, is_enabled, updated_by, updated_at "
            "FROM notification_channels ORDER BY name"
        )
        return [Channel(**r) for r in rows]

    def save_channel(self, data: ChannelInput, actor: str, channel_id: UUID | None = None) -> None:
        if data.kind == "email":
            if not self.has_mail:
                raise BadRequestError("This server has no mail server yet. Set SMTP_HOST first.")
            self._check_recipients(data.recipients)
        elif not self._credentials.value(data.credential):
            raise BadRequestError("This credential does not exist.")
        else:
            _check_address(self._credentials.value(data.credential) or "")
        values = {**data.model_dump(), "actor": actor, "id": channel_id}
        if channel_id is None:
            done = self.pg.run(
                "INSERT INTO notification_channels (name, kind, recipients, credential, "
                "is_enabled, updated_by) VALUES (%(name)s, %(kind)s, %(recipients)s, "
                "%(credential)s, %(is_enabled)s, %(actor)s) ON CONFLICT DO NOTHING", values,
            )  # fmt: skip
            if not done:
                raise ConflictError("A channel with this name exists.")
        elif not self.pg.run(
            "UPDATE notification_channels SET name = %(name)s, kind = %(kind)s, "
            "recipients = %(recipients)s, credential = %(credential)s, "
            "is_enabled = %(is_enabled)s, updated_by = %(actor)s, updated_at = now() "
            "WHERE id = %(id)s", values,
        ):  # fmt: skip
            raise NotFoundError("This channel does not exist.")

    def delete_channel(self, channel_id: UUID) -> None:
        if not self.pg.run("DELETE FROM notification_channels WHERE id = %s", [channel_id]):
            raise NotFoundError("This channel does not exist.")

    def _check_recipients(self, recipients: Iterable[str]) -> None:
        allowed = [d.strip().lower().lstrip("@") for d in
                   self.settings.smtp_allowed_domains.split(",") if d.strip()]  # fmt: skip
        for address in recipients:
            if allowed and address.rpartition("@")[2] not in allowed:
                raise BadRequestError(
                    f"{address} is outside of the domains that this server may write to."
                )

    def routes(self) -> list[Route]:
        rows = self.pg.all(
            "SELECT r.id, r.topic, r.min_severity, r.owner, r.after_minutes, r.channel_id, "
            "c.name AS channel, r.updated_by, r.updated_at FROM notification_routes r "
            "JOIN notification_channels c ON c.id = r.channel_id ORDER BY r.topic, c.name"
        )
        return [Route(**r) for r in rows]

    def add_route(self, data: RouteInput, actor: str) -> None:
        if data.after_minutes and data.topic != "alert":
            raise BadRequestError("Only alerts can wait for somebody to take them.")
        if not any(c.id == data.channel_id for c in self.channels()):
            raise NotFoundError("This channel does not exist.")
        self.pg.run(
            "INSERT INTO notification_routes (topic, min_severity, owner, after_minutes, "
            "channel_id, updated_by) VALUES (%(topic)s, %(min_severity)s, %(owner)s, "
            "%(after_minutes)s, %(channel_id)s, %(actor)s)", {**data.model_dump(), "actor": actor},
        )  # fmt: skip

    def delete_route(self, route_id: UUID) -> None:
        if not self.pg.run("DELETE FROM notification_routes WHERE id = %s", [route_id]):
            raise NotFoundError("This route does not exist.")

    def silences(self) -> list[Silence]:
        rows = self.pg.all(
            "SELECT id, topic, matching, reason, starts_at, ends_at, created_by "
            "FROM notification_silences WHERE ends_at > now() - INTERVAL '30 days' "
            "ORDER BY starts_at DESC"
        )
        return [Silence(**r) for r in rows]

    def add_silence(self, data: SilenceInput, actor: str) -> None:
        self.pg.run(
            "INSERT INTO notification_silences (topic, matching, reason, starts_at, ends_at, "
            "created_by) VALUES (%(topic)s, %(matching)s, %(reason)s, %(starts_at)s, %(ends_at)s, "
            "%(actor)s)", {**data.model_dump(), "actor": actor},
        )  # fmt: skip

    def end_silence(self, silence_id: UUID) -> None:
        """The record stays, so that everybody can see why nothing came."""
        if not self.pg.run(
            "UPDATE notification_silences SET ends_at = greatest(now(), starts_at + INTERVAL "
            "'1 second') WHERE id = %s AND ends_at > now()", [silence_id],
        ):  # fmt: skip
            raise NotFoundError("This maintenance period is over or does not exist.")

    # --- writing messages --------------------------------------------------------------------

    def queue(
        self, topic: Topic, dedupe: str, subject: str, text: str, *, link: str = "",
        severity: Severity = "informational", owner: str = "", extra: dict[str, Any] | None = None,
        only: Channel | None = None, after: int = 0,
    ) -> int:  # fmt: skip
        """Writes the message once for each channel that a route names."""
        subject = " ".join(subject.split())[:200]
        body = {"text": text[:4000], "link": f"{self.public_url}{link}" if link else ""}
        targets: dict[str, UUID | None] = {}
        if only:
            targets[only.name] = only.id
        else:
            enabled = {c.id for c in self.channels() if c.is_enabled}
            rank = SEVERITIES.index(severity)
            for route in self.routes():
                if (
                    route.topic == topic and route.channel_id in enabled
                    and rank >= SEVERITIES.index(route.min_severity)
                    and route.owner in ("", owner) and route.after_minutes == after
                ):  # fmt: skip
                    targets[route.channel] = route.channel_id
        status = "silenced" if self._is_silent(topic, subject) and not only else "queued"
        return sum(
            self._insert(topic, dedupe, name, target, severity, subject,
                         {**body, **(extra or {})}, status)
            for name, target in targets.items()
        )  # fmt: skip

    def _insert(
        self, topic: str, dedupe: str, channel: str, channel_id: UUID | None, severity: str,
        subject: str, body: dict[str, Any], status: str,
    ) -> int:  # fmt: skip
        return self.pg.run(
            "INSERT INTO notifications (topic, dedupe, channel, channel_id, severity, subject, "
            "body, status) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
            [topic, dedupe[:300], channel, channel_id, severity, subject, json.dumps(body), status],
        )

    def _is_silent(self, topic: str, subject: str) -> bool:
        return self.pg.one(
            "SELECT 1 AS x FROM notification_silences WHERE starts_at <= now() AND ends_at > now() "
            "AND topic IN ('', %s) AND (matching = '' OR position(lower(matching) IN %s) > 0) "
            "LIMIT 1", [topic, subject.lower()],
        ) is not None  # fmt: skip

    def alerts(self, created: list[Alert]) -> int:
        """New alerts. Many of one rule at once become one message."""
        count = 0
        by_rule: dict[tuple[str, str], list[Alert]] = defaultdict(list)
        for alert in created:
            by_rule[alert.rule_name, alert.severity].append(alert)
            count += self._to_server(alert)
        for (rule, severity), alerts in by_rule.items():
            if len(alerts) > SEVERAL:
                ids = sorted(str(a.id) for a in alerts)
                count += self.queue(
                    "alert", f"alerts:{ids[0]}:{len(ids)}",
                    f"[{severity}] {len(alerts)} new alerts: {rule}",
                    f"The rule {rule} raised {len(alerts)} alerts at once.",
                    link="/alerts", severity=alerts[0].severity,
                )  # fmt: skip
                continue
            for alert in alerts:
                count += self._alert(alert, "New alert", f"alert:{alert.id}", 0)
        return count

    def _alert(self, alert: Alert, what: str, dedupe: str, after: int) -> int:
        # No user, computer or address: mail passes servers of others. The link needs a sign-in.
        return self.queue(
            "alert", dedupe, f"[{alert.severity}] {what}: {alert.rule_name}",
            f"{alert.rule_name}\nSeverity: {alert.severity}\nFirst seen: "
            f"{alert.first_seen:%Y-%m-%d %H:%M:%S} UTC\nEvents: {alert.event_count}\n"
            f"ATT&CK: {', '.join(alert.mitre) or 'not mapped'}",
            link=f"/alerts/{alert.id}", severity=alert.severity, owner=alert.assignee, after=after,
        )  # fmt: skip

    def _to_server(self, alert: Alert) -> int:
        """The webhook of the settings. Its receivers know the form of version 0.4."""
        lowest = SEVERITIES.index(self.settings.alert_webhook_min_severity)
        if not self.settings.alert_webhook_url.get_secret_value() or (
            SEVERITIES.index(alert.severity) < lowest
        ):
            return 0
        link = f"{self.public_url}/alerts/{alert.id}"
        subject = f"[{alert.severity}] {alert.title}"
        body = {
            "text": f"{subject} {link}",
            "alert": {
                "id": str(alert.id), "title": alert.title, "severity": alert.severity,
                "rule": alert.rule_name, "first_seen": alert.first_seen.isoformat(),
                "last_seen": alert.last_seen.isoformat(), "event_count": alert.event_count,
                "mitre": alert.mitre, "link": link,
            },
        }  # fmt: skip
        status = "silenced" if self._is_silent("alert", subject) else "queued"
        return self._insert("alert", f"alert:{alert.id}", SERVER, None, alert.severity,
                            f"[{alert.severity}] {alert.rule_name}", body, status)  # fmt: skip

    def tell_server(self, topic: Topic, dedupe: str, text: str) -> int:
        """A sentence for the webhook of the settings, when there is one."""
        if not self.settings.alert_webhook_url.get_secret_value():
            return 0
        return self._insert(
            topic, dedupe, SERVER, None, "informational", text[:200], {"text": text}, "queued"
        )

    def escalate(self, open_alerts: list[Alert], now: datetime | None = None) -> int:
        """Alerts that nobody took in the time that a route gives."""
        now = now or datetime.now(UTC)
        waits = {r.after_minutes for r in self.routes() if r.topic == "alert" and r.after_minutes}
        return sum(
            self._alert(alert, f"Nobody took this for {wait} minutes",
                        f"escalation:{wait}:{alert.id}", wait)
            for wait in waits for alert in open_alerts
            if alert.status == "new" and not alert.assignee
            and timedelta(minutes=wait) <= now - alert.created_at < timedelta(days=2)
        )  # fmt: skip

    def test(self, channel_id: UUID, actor: str) -> Notification:
        """Sends now, past the queue and maintenance periods."""
        channel = next((c for c in self.channels() if c.id == channel_id), None)
        if channel is None:
            raise NotFoundError("This channel does not exist.")
        dedupe = f"test:{channel_id}:{datetime.now(UTC).isoformat()}"
        self.queue("platform", dedupe, "OriSOC test message",
                   f"{actor} tested the channel {channel.name}. Nothing happened.",
                   only=channel)  # fmt: skip
        self.send_due(dedupe=dedupe)
        row = self.pg.one(f"SELECT {_ROW} FROM notifications WHERE dedupe = %s", [dedupe])
        assert row  # noqa: S101
        return Notification(**row)

    # --- sending -----------------------------------------------------------------------------

    def send_due(self, limit: int = 50, dedupe: str = "") -> int:
        """Several processes can do this at the same time. Each takes other messages."""
        rows = self.pg.all(
            # When a process dies while it sends, the message is due again after five minutes.
            "UPDATE notifications SET status = 'sending', attempts = attempts + 1, "
            "next_try = now() + INTERVAL '5 minutes' WHERE id IN (SELECT id FROM notifications "
            "WHERE status IN ('queued', 'sending') AND next_try <= now() "
            "AND (%(only)s = '' OR dedupe = %(only)s) ORDER BY next_try "
            "LIMIT %(limit)s FOR UPDATE SKIP LOCKED) "
            "RETURNING id, topic, channel, channel_id, severity, subject, body, attempts, "
            "created_at", {"limit": limit, "only": dedupe},
        )  # fmt: skip
        channels = {c.id: c for c in self.channels()} if rows else {}
        accepted = 0
        for row in sorted(rows, key=lambda r: r["created_at"]):
            problem, unclear = "", False
            try:
                self._send(row, channels.get(row["channel_id"]))
            except UnclearError as exc:
                problem, unclear = str(exc), True
            except AppError as exc:
                problem = str(exc)
            except Exception as exc:  # a receiver can break in any way, and the next one waits
                logger.exception("delivery_failed")
                problem = type(exc).__name__
            if not problem:
                accepted += self._set(row["id"], "accepted", "")
                continue
            is_last = row["attempts"] > len(WAITS) or bool(dedupe)
            status = ("unknown" if unclear else "failed") if is_last else "queued"
            wait = WAITS[min(row["attempts"], len(WAITS)) - 1]
            self._set(row["id"], status, problem, wait)
            logger.warning("delivery_problem", extra={
                "channel": row["channel"], "problem": problem, "status": status})  # fmt: skip
        return accepted

    def _set(self, number: UUID, status: str, problem: str, wait: int = 0) -> int:
        return self.pg.run(
            "UPDATE notifications SET status = %s, problem = %s, "
            "accepted_at = CASE WHEN %s = 'accepted' THEN now() END, "
            "next_try = now() + make_interval(mins => %s) WHERE id = %s",
            [status, problem[:500], status, wait, number],
        )

    def _send(self, row: dict[str, Any], channel: Channel | None) -> None:
        if row["channel"] == SERVER and row["channel_id"] is None:
            self._post(self.settings.alert_webhook_url.get_secret_value(), row["id"], row["body"])
            return
        if channel is None or not channel.is_enabled:
            raise BadRequestError("The channel was deleted or turned off.")
        if channel.kind == "email":
            self._mail(channel, row)
            return
        body = {
            "id": str(row["id"]), "topic": row["topic"], "severity": row["severity"],
            "subject": row["subject"], "text": f"{row['subject']}\n{row['body']['text']}\n"
            f"{row['body'].get('link', '')}".strip(), "link": row["body"].get("link", ""),
        }  # fmt: skip
        self._post(self._credentials.value(channel.credential) or "", row["id"], body)

    def _post(self, url: str, number: UUID, body: dict[str, Any]) -> None:
        _check_address(url)
        try:
            answer = self._client.post(url, json=body, headers={"X-OriSOC-Message": str(number)})
        except (httpx.ReadTimeout, httpx.ReadError, httpx.RemoteProtocolError) as exc:
            raise UnclearError(f"No answer after sending ({type(exc).__name__}).") from exc
        except httpx.HTTPError as exc:
            # The address can hold a secret, so it is in no message.
            raise BadRequestError(f"Not reachable ({type(exc).__name__}).") from exc
        if answer.status_code >= 300:
            raise BadRequestError(f"The receiver answered with HTTP {answer.status_code}.")

    def _mail(self, channel: Channel, row: dict[str, Any]) -> None:
        s = self.settings
        if not self.has_mail:
            raise BadRequestError("This server has no mail server. Set SMTP_HOST.")
        self._check_recipients(channel.recipients)  # the list of domains can have changed
        mail = EmailMessage()
        mail["Subject"] = row["subject"]
        mail["From"] = s.smtp_from
        mail["To"] = ", ".join(channel.recipients)
        mail["Date"] = row["created_at"]
        mail["Message-ID"] = f"<{row['id']}@{s.smtp_from.rpartition('@')[2].strip('> ')}>"
        mail["Auto-Submitted"] = "auto-generated"
        link = row["body"].get("link", "")
        mail.set_content(
            f"{row['body']['text']}\n\n{link + chr(10) + chr(10) if link else ''}"
            "OriSOC sent this. The link asks for a sign-in and shows only what you may see.\n"
        )
        context = ssl.create_default_context(cafile=s.smtp_ca_file or None)
        password = s.smtp_password.get_secret_value()
        if password and s.smtp_security == "none":
            raise BadRequestError("A password is never sent without encryption. Set SMTP_SECURITY.")
        sent = False
        try:
            if self._smtp:
                server = self._smtp(s.smtp_host, s.smtp_port)
            elif s.smtp_security == "tls":
                server = smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, timeout=20, context=context)
            else:
                server = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=20)
            with server:
                if s.smtp_security == "starttls":
                    server.starttls(context=context)
                if s.smtp_user:
                    server.login(s.smtp_user, password)
                sent = True
                refused = server.send_message(mail)
        except smtplib.SMTPResponseException as exc:
            raise BadRequestError(
                f"The mail server refused the message ({exc.smtp_code})."
            ) from exc
        except smtplib.SMTPRecipientsRefused as exc:
            raise BadRequestError("The mail server refused every recipient.") from exc
        except (smtplib.SMTPServerDisconnected, TimeoutError) as exc:
            if sent:
                raise UnclearError("The connection ended while the mail was sent.") from exc
            raise BadRequestError("The mail server did not answer.") from exc
        except (smtplib.SMTPException, OSError) as exc:
            raise BadRequestError(
                f"The mail server cannot be used ({type(exc).__name__})."
            ) from exc
        if refused:
            raise BadRequestError(f"The mail server refused {len(refused)} recipients.")

    # --- history -----------------------------------------------------------------------------

    def history(self, status: str = "", limit: int = 200) -> list[Notification]:
        rows = self.pg.all(
            f"SELECT {_ROW} FROM notifications WHERE %(s)s = '' OR status = %(s)s "
            "ORDER BY created_at DESC LIMIT %(l)s", {"s": status, "l": limit},
        )  # fmt: skip
        return [Notification(**r) for r in rows]

    def again(self, number: UUID) -> None:
        if not self.pg.run(
            "UPDATE notifications SET status = 'queued', attempts = 0, next_try = now() "
            "WHERE id = %s AND status IN ('failed', 'unknown', 'silenced', 'queued')", [number],
        ):  # fmt: skip
            raise NotFoundError("This message is not waiting for anything.")

    def figures(self) -> dict[str, float]:
        """For the monitoring."""
        row = self.pg.one(
            "SELECT count(*) FILTER (WHERE status IN ('queued', 'sending')) AS waiting, "
            "count(*) FILTER (WHERE status IN ('failed', 'unknown') "
            "AND created_at > now() - INTERVAL '1 day') AS failed, "
            "coalesce(extract(epoch FROM now() - min(created_at) FILTER "
            "(WHERE status IN ('queued', 'sending'))), 0) AS oldest FROM notifications"
        )
        return {k: float(v) for k, v in (row or {}).items()}

    def clean_up(self) -> int:
        return self.pg.run(
            "DELETE FROM notifications WHERE created_at < now() - make_interval(days => %s) "
            "AND status NOT IN ('queued', 'sending')", [KEEP_DAYS],
        )  # fmt: skip


def _check_address(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise BadRequestError("The credential has to hold an address with https://.")
    # Cloud servers give their own passwords to everybody who asks at these.
    if re.fullmatch(r"169\.254\.\d+\.\d+|metadata\.google\.internal|fd00:ec2::254|fe80:.*",
                    parts.hostname, re.I):  # fmt: skip
        raise BadRequestError("This address is not allowed.")
