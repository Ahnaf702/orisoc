"""Raises an alert when somebody changes what protects this platform: a rule that is turned off, a
source that is deleted, a sign-in that becomes weaker. The records come from the audit log, which
the application can only add to."""

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4, uuid5

from app.core.clickhouse import Database
from app.core.config import Severity
from app.siem.alerts import Alert, AlertService

_NAMESPACE = UUID("6d0f2f0e-5f3b-4c0b-9a34-1f3b7c9e2d11")
RULE_ID = uuid5(_NAMESPACE, "changed protection")
RULE_NAME = "Protection of the platform changed"
LOOK_BACK = timedelta(minutes=15)

# action of the audit log: (severity, what happened)
WATCHED: dict[str, tuple[Severity, str]] = {
    "detection.delete": ("medium", "A detection rule was deleted"),
    "source.delete": ("high", "A log source was deleted"),
    "input.delete": ("medium", "An input was deleted"),
    "routing.create": ("medium", "A rule that can drop events was made"),
    "routing.update": ("medium", "A rule that can drop events was changed"),
    "parser.delete": ("medium", "A parser was deleted"),
    "auth.policy": ("high", "The rules for signing in were changed"),
    "user.second_factor_reset": ("medium", "The second factor of an account was removed"),
    "token.create": ("low", "A token for another system was made"),
    "role.save": ("medium", "A role was changed"),
    "channel.delete": ("medium", "A channel for messages was deleted"),
    "route.delete": ("medium", "A route for messages was deleted"),
    "silence.create": ("low", "A maintenance period without messages was started"),
    "report.delete": ("low", "A report was deleted"),
    "audit.receiver": ("high", "The independent copy of the audit log was changed"),
    "compliance.measuring": ("medium", "The measuring of controls was turned on or off"),
    "playbook.switch": ("medium", "All playbooks were stopped or started"),
    "ai.policy_change": ("medium", "What may go to language models was changed"),
}
_OFF: dict[str, tuple[Severity, str, tuple[str, ...]]] = {
    "detection.update": ("medium", "A detection rule was turned off", ("rule", "is_enabled")),
    "source.update": ("high", "A log source was turned off", ("settings", "is_enabled")),
    "input.update": ("medium", "An input was turned off", ("is_enabled",)),
}


def judge(action: str, details: dict[str, Any]) -> tuple[Severity, str] | None:
    if action in WATCHED:
        return WATCHED[action]
    if action in _OFF:
        severity, text, path = _OFF[action]
        value: Any = details
        for name in path:
            value = value.get(name) if isinstance(value, dict) else None
        if value is False:
            return severity, text
    return None


def watch(db: Database, alerts: AlertService, now: datetime | None = None) -> list[Alert]:
    now = now or datetime.now(UTC)
    names = [*WATCHED, *_OFF]
    rows = db.query(
        "SELECT event_id, ts, actor_email, ip, action, resource, details "
        f"FROM {db.app}.audit_log WHERE ts > {{since:DateTime64(3, 'UTC')}} "
        "AND outcome = 'success' AND action IN {names:Array(String)} ORDER BY ts LIMIT 1000",
        {"since": now - LOOK_BACK, "names": names}, account="rw",
    ).dicts()  # fmt: skip
    created = []
    for row in rows:
        found = judge(row["action"], json.loads(row["details"] or "{}"))
        key = str(row["event_id"])
        if found is None or alerts.for_group(RULE_ID, key, row["ts"] - timedelta(seconds=1)):
            continue
        severity, text = found
        alert = Alert(
            id=uuid4(), rule_id=RULE_ID, rule_name=RULE_NAME, severity=severity, status="new",
            title=f"{text}: {row['resource']}"[:300], group_key=key, mitre=["T1562"],
            description=f"{row['actor_email']} did this ({row['action']}). It can be ordinary "
            "work. Ask the person when nobody planned it.", first_seen=row["ts"],
            last_seen=row["ts"], event_count=1, user=row["actor_email"].partition("@")[0],
            src_ip=row["ip"], created_at=now, updated_at=now, confidence=40,
        )  # fmt: skip
        alerts.write(alert)
        alerts.add_activity(alert.id, "created", "detection", "Raised by the audit log",
                            {"audit": key})  # fmt: skip
        created.append(alert)
    return created
