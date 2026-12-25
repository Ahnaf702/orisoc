"""Looks for new indicators in events that are stored already.

An indicator often becomes known days after the attack. Events are matched when they arrive, so
this looks back once for every indicator that is new.
"""

import json
import logging
from datetime import UTC, datetime, timedelta
from uuid import uuid4, uuid5

from app.core.clickhouse import Database
from app.siem.alerts import Alert, AlertService, Evidence
from app.siem.pipeline import NAMESPACE
from app.siem.query import field_query
from app.siem.risk import alert_risk

logger = logging.getLogger("retro")
RULE_ID = uuid5(NAMESPACE, "retro")
_FIELDS = {"ip": ("src_ip", "dst_ip"), "domain": ("domain",), "hash": ("file_hash",),
           "url": ("url",)}  # fmt: skip
MAX_ALERTS = 50


def match_history(db: Database, days: int = 30, now: datetime | None = None) -> list[Alert]:
    """Check indicators that came since the last run. Returns new alerts."""
    now = now or datetime.now(UTC)
    beats = f"{db.app}.service_heartbeats"
    row = db.query(f"SELECT max(ts) FROM {beats} WHERE service = 'retro'", account="rw").rows[0]
    since = row[0] if row[0] and row[0].year > 2000 else now - timedelta(days=1)
    alerts, created = AlertService(db), []
    for kind, columns in _FIELDS.items():
        for column in columns:
            created += _match(db, alerts, kind, column, since, now, days)
    db.insert(beats, [["retro", "retro-1", now, json.dumps({"alerts": len(created)})]],
              ["service", "instance", "ts", "stats"])  # fmt: skip
    return created


def _match(
    db: Database, alerts: AlertService, kind: str, column: str, since: datetime, now: datetime,
    days: int,
) -> list[Alert]:  # fmt: skip
    rows = db.query(
        f"SELECT i.value, i.named_by, i.highest, e.n, e.first, e.last, e.hosts, e.users, e.sources "
        f"FROM (SELECT value, argMax(source, score) AS named_by, max(score) AS highest "
        f"FROM {db.app}.indicators FINAL WHERE type = {{kind:String}} AND is_deleted = false "
        "AND updated_at > {since:DateTime64(3, 'UTC')} "
        "AND (valid_until IS NULL OR valid_until > now()) GROUP BY value) AS i "
        f"INNER JOIN (SELECT {column} AS value, count() AS n, min(timestamp) AS first, "
        "max(timestamp) AS last, groupUniqArray(20)(host) AS hosts, "
        "groupUniqArray(20)(user) AS users, groupUniqArray(20)(src_ip) AS sources "
        f"FROM {db.analytics}.security_events WHERE timestamp > {{start:DateTime64(3, 'UTC')}} "
        f"AND threat_indicator = '' AND {column} != '' AND {column} IN (SELECT value "
        f"FROM {db.app}.indicators WHERE type = {{kind:String}} "
        "AND updated_at > {since:DateTime64(3, 'UTC')}) GROUP BY value) AS e "
        "ON e.value = i.value ORDER BY i.highest DESC, e.n DESC LIMIT {limit:UInt32}",
        {"kind": kind, "since": since, "start": now - timedelta(days=days), "limit": MAX_ALERTS},
        account="rw",
    ).rows
    created = []
    for value, source, score, count, first, last, hosts, users, sources in rows:
        key = f"{kind}:{value}"
        if alerts.for_group(RULE_ID, key, now - timedelta(days=days)):
            continue
        risk = alert_risk("high", 70, threat_score=int(score))
        entities = {column: [value], "host": [h for h in hosts if h],
                    "user": [u for u in users if u],
                    "src_ip": [s for s in sources if s]}  # fmt: skip
        alert = Alert(
            id=uuid4(), rule_id=RULE_ID, rule_name="Known indicator in older events",
            title=f"Known indicator in older events: {value}", severity="high", status="new",
            description=f"{source} named {value} as malicious after {count} events with it had "
                        "been stored.",
            group_key=key, mitre=["T1071"], first_seen=first, last_seen=last,
            event_count=int(count), entities={k: v for k, v in entities.items() if v},
            src_ip=next(iter(entities["src_ip"]), ""), host=next(iter(entities["host"]), ""),
            user=next(iter(entities["user"]), ""), dst_ip=value if column == "dst_ip" else "",
            evidence=[Evidence(label="Events with this value", query=field_query(column, value),
                               start=first, end=last, count=int(count))],
            threat_score=int(score), confidence=70, risk_score=risk.score,
            risk_reasons=risk.reasons, created_at=now, updated_at=now,
        )  # fmt: skip
        alerts.write(alert)
        alerts.add_activity(alert.id, "created", "threat intelligence", f"Named by {source}")
        logger.info("retro_alert", extra={"alert": str(alert.id), "indicator": value})
        created.append(alert)
    return created
