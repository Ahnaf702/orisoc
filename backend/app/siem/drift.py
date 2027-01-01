"""Whether the settings are still those that somebody agreed to.

A baseline is a picture of what decides about protection: models and what they may see, routing,
rules, retention, sign-in, exports, scopes and desks. It holds sums of values and never a secret.
Each later picture is compared with it, and a difference is told once, until somebody accepts the
new state as the baseline or puts the old one back.
"""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app import __version__
from app.core.clickhouse import Database
from app.core.config import IntelSettings
from app.core.errors import NotFoundError
from app.core.postgres import Postgres
from app.services.store import Store
from app.siem.delivery import DeliveryService

# Settings of the server that change how OriSOC protects. Secrets are not among them.
WATCHED = ("response_mode", "response_self_approval", "response_protected", "siem_retention_days",
           "mask_card_numbers", "detection_interval_seconds", "intel_internal_domains", "public_url")  # fmt: skip
TABLES = {
    "language models": "SELECT p.name, p.kind, p.base_url, p.model, p.is_local, p.is_enabled, r.revision, r.region, "
                       "r.data_class, r.purposes, r.approved_until FROM ai_providers p LEFT JOIN "
                       "ai_provider_rules r ON r.provider_id = p.id ORDER BY p.name",
    "policy for language models": "SELECT settings FROM ai_policy",
    "sign-in": "SELECT settings FROM auth_policy",
    "roles": "SELECT name, permissions FROM roles ORDER BY name",
    "settings with versions": "SELECT kind, name, version, status FROM config_records WHERE kind IN ('scope', "
                              "'compartment', 'export_policy', 'playbook', 'desk', 'archive_target', 'recipient', "
                              "'endpoint_connection', 'completeness', 'oversight_policy') AND status <> 'deleted' "
                              "ORDER BY kind, name",
    "messages": "SELECT topic, min_severity, owner, after_minutes FROM notification_routes ORDER BY 1, 2, 3, 4",
}  # fmt: skip


class Baseline(BaseModel):
    model_config = ConfigDict(extra="forbid")
    parts: dict[str, dict[str, str]]  # part: item: sum
    taken_at: datetime
    note: str = Field(default="", max_length=1000)


def _sum(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()[:16]


class DriftService:
    def __init__(
        self, pg: Postgres, db: Database, settings: IntelSettings, delivery: DeliveryService
    ) -> None:
        self.pg, self.db, self.settings, self.delivery = pg, db, settings, delivery
        self.store = Store(pg, "baseline", Baseline, "baseline")

    def picture(self) -> dict[str, dict[str, str]]:
        found: dict[str, dict[str, str]] = {
            "release": {"version": __version__},
            "server": {n: _sum(getattr(self.settings, n, None)) for n in WATCHED},
        }
        for part, sql in TABLES.items():
            found[part] = {}
            for index, row in enumerate(self.pg.all(sql)):
                name = str(row.get("name") or index)
                found[part][
                    f"{row['kind']} {name}" if part == "settings with versions" else name
                ] = _sum(dict(row))
        rows = self.db.query(
            f"SELECT name, version, is_enabled FROM {self.db.app}.detection_rules FINAL WHERE is_deleted = false",
            account="rw").rows  # fmt: skip
        found["detection rules"] = {str(r[0]): _sum(list(r)) for r in rows}
        routes = self.db.query(
            f"SELECT * EXCEPT (updated_at, version) FROM {self.db.app}.routing_rules FINAL "
            "WHERE is_deleted = false ORDER BY id", account="rw").dicts()  # fmt: skip
        found["routing"] = {str(r.get("name") or r["id"]): _sum(r) for r in routes}
        return found

    def accept(self, note: str, actor: str) -> None:
        data = Baseline(parts=self.picture(), taken_at=datetime.now(UTC), note=note)
        found = self.store.named("current")
        if found:
            self.store.update(found.id, "current", data, actor)
        else:
            self.store.create("current", data, actor)

    def differences(self) -> list[dict[str, str]]:
        found = self.store.named("current")
        if found is None:
            raise NotFoundError(
                "There is no baseline yet. Accept the present settings as one first."
            )
        before, now = found.data.parts, self.picture()
        result = []
        for part in sorted({*before, *now}):
            old, new = before.get(part, {}), now.get(part, {})
            for item in sorted({*old, *new}):
                if old.get(item) != new.get(item):
                    change = "new" if item not in old else "gone" if item not in new else "changed"
                    result.append({"part": part, "item": item, "change": change})
        return result

    def watch(self) -> int:
        """Tells about a difference once: the same set of differences gives the same message."""
        try:
            found = self.differences()
        except NotFoundError:
            return 0
        if not found:
            return 0
        text = "\n".join(f"{d['part']}: {d['item']} ({d['change']})" for d in found[:50])
        return self.delivery.queue(
            "source", f"drift:{_sum(found)}", f"{len(found)} settings differ from the baseline", text,
            link="/evidence", severity="medium")  # fmt: skip
