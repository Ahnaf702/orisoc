"""One view of everything that delivers data: log sources that send, and inputs that OriSOC asks.

The numbers come from the stored events, from what the inputs report after every round, and from
the list of problems. Nothing here is estimated."""

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel

from app.core.clickhouse import Database
from app.core.postgres import Postgres
from app.siem import catalog
from app.siem.inputs import INPUTS, InputService
from app.siem.sources import SourceService

State = Literal["active", "silent", "waiting", "failed", "off"]


class Instance(BaseModel):
    """A configured connection."""

    id: UUID
    kind: Literal["source", "input"]
    name: str
    way: str  # syslog, http, or the kind of the input
    way_title: str
    delivers: str
    integration: str = ""
    vendor: str = ""
    product: str = ""
    parser: str = ""
    state: State
    health: Literal["good", "warning", "bad", "none"]
    error: str = ""
    error_kind: str = ""
    failures: int = 0
    last_success: datetime | None = None
    last_data: datetime | None = None
    events_24h: int = 0
    unparsed_24h: int = 0
    partial_hour: int = 0
    events_per_second: float = 0  # average of five minutes
    delay_seconds: float | None = None  # between the event and its arrival
    duration_ms: int = 0  # of the last round of an input


class IntegrationService:
    def __init__(self, db: Database, pg: Postgres, sources: SourceService) -> None:
        self.db = db
        self.sources = sources
        self.inputs = InputService(pg)
        self.pg = pg

    def _activity(self) -> dict[str, dict[str, Any]]:
        rows = self.db.query(
            "SELECT source_name, sumIf(a.events, a.hour > now() - INTERVAL 24 HOUR) AS events, "
            "sumIf(a.unparsed, a.hour > now() - INTERVAL 24 HOUR) AS unparsed, "
            "max(a.last_received) AS last "
            f"FROM {self.db.analytics}.source_activity AS a GROUP BY source_name"
        ).dicts()
        return {r["source_name"]: r for r in rows}

    def _recent(self) -> dict[str, dict[str, Any]]:
        """The last hour, from the events themselves."""
        rows = self.db.query(
            "SELECT source_name, countIf(parse_status = 'partial') AS partial, "
            "countIf(received_at > now() - INTERVAL 5 MINUTE) / 300 AS eps, "
            "quantile(0.5)(greatest(0, dateDiff('millisecond', timestamp, received_at))) AS delay "
            f"FROM {self.db.analytics}.security_events "
            "WHERE received_at > now() - INTERVAL 1 HOUR AND timestamp > now() - INTERVAL 7 DAY "
            "GROUP BY source_name"
        ).dicts()
        return {r["source_name"]: r for r in rows}

    def instances(self) -> list[Instance]:
        activity, recent = self._activity(), self._recent()
        known = {e.id: e for e in catalog.load()}
        found: list[Instance] = []
        for source in self.sources.all():
            state: State = source.state
            found.append(self._instance(
                activity, recent, known, id=source.id, kind="source", name=source.name,
                way=source.transport, delivers="logs", integration=source.integration,
                way_title="Syslog" if source.transport == "syslog" else "HTTPS and webhooks",
                parser=source.parser, state=state, last_success=source.last_received,
                last_data=source.last_received,
            ))  # fmt: skip
        for item in self.inputs.all():
            title = INPUTS[item.kind].title if item.kind in INPUTS else item.kind
            state = "active" if item.status == "active" else (
                "failed" if item.status == "failed" else "waiting")  # fmt: skip
            found.append(self._instance(
                activity, recent, known, id=item.id, kind="input", name=item.name,
                way=item.kind, way_title=title, integration=item.integration,
                delivers=INPUTS[item.kind].delivers if item.kind in INPUTS else "logs",
                parser=str(item.settings.get("parser") or ""),
                state=state if item.is_enabled else "off", error=item.error,
                error_kind=item.error_kind, failures=item.failures, duration_ms=item.duration_ms,
                last_success=item.last_success, last_data=item.last_data,
            ))  # fmt: skip
        return sorted(found, key=lambda i: i.name.lower())

    @staticmethod
    def _instance(
        activity: dict[str, Any], recent: dict[str, Any], known: dict[str, catalog.Entry],
        **values: Any,
    ) -> Instance:  # fmt: skip
        day, hour = activity.get(values["name"], {}), recent.get(values["name"], {})
        entry = known.get(values["integration"])
        events, unparsed = int(day.get("events", 0)), int(day.get("unparsed", 0))
        health = {"off": "none", "waiting": "none", "failed": "bad", "silent": "warning"}.get(
            values["state"], "good"
        )
        if health == "good" and events and unparsed / events > 0.05:
            health = "warning"
        return Instance(
            **values, health=health, vendor=entry.vendor if entry else "",
            product=entry.product if entry else "", events_24h=events, unparsed_24h=unparsed,
            partial_hour=int(hour.get("partial", 0)),
            events_per_second=round(float(hour.get("eps", 0)), 2),
            delay_seconds=round(float(hour["delay"]) / 1000, 1) if "delay" in hour else None,
        )  # fmt: skip

    def overview(self) -> dict[str, Any]:
        instances = self.instances()
        states = {s: sum(i.state == s for i in instances)
                  for s in ("active", "silent", "waiting", "failed", "off")}  # fmt: skip
        problems = {
            r["kind"]: int(r["n"])
            for r in self.pg.all(
                "SELECT kind, sum(repeated) AS n FROM integration_log "
                "WHERE ts > now() - interval '24 hours' GROUP BY kind"
            )
        }
        hours = self.db.query(
            "SELECT a.hour AS hour, sum(a.events) AS events, sum(a.unparsed) AS unparsed "
            f"FROM {self.db.analytics}.source_activity AS a "
            "WHERE a.hour > now() - INTERVAL 24 HOUR GROUP BY hour ORDER BY hour"
        ).dicts()
        # Senders without a source count too: their events are stored.
        recent = self._recent()
        delays = [i.delay_seconds for i in instances if i.delay_seconds is not None]
        return {
            "at": datetime.now(UTC),
            "total": len(instances),
            "states": states,
            "events_24h": sum(int(h["events"]) for h in hours),
            "unparsed_24h": sum(int(h["unparsed"]) for h in hours),
            "partial_hour": sum(int(r["partial"]) for r in recent.values()),
            "events_per_second": round(sum(float(r["eps"]) for r in recent.values()), 2),
            "problems_24h": {k: problems.get(k, 0)
                             for k in ("auth", "network", "api", "data", "config", "other")},
            "slowest_delay_seconds": max(delays, default=None),
            "hours": [{"hour": h["hour"], "events": int(h["events"]),
                       "unparsed": int(h["unparsed"])} for h in hours],
        }  # fmt: skip
