"""Makes the databases ready for version 0.6 again, before a way back to it.

Usage: python -m app.cli.prepare_rollback          show what would change
       python -m app.cli.prepare_rollback --yes    change it, and write the originals to stdout

Version 0.6 starts with the databases of 0.7 and passes over the new tables. Only playbooks need
work, because 0.6 refuses a playbook with a word that it does not know, and then starts none at all:

- A playbook that uses nothing new loses the empty new settings and stays in use.
- A playbook that does things at the same time, repeats, calls another, waits for a window or looks
  into the logs, or that starts by itself in a new way, is taken out of use.
- Runs of such playbooks are stopped. Actions that wait for a decision stay under Response.

Obligations, findings, audits, reports, boards and the seal of the audit log stay for the next
upgrade. Nobody measures, delivers, reminds or seals in between: a deadline that passes while 0.6
runs is noticed after the next upgrade.
"""

import json
import sys
from typing import Any

from psycopg.types.json import Jsonb

from app.core.clickhouse import Database
from app.core.config import get_settings
from app.core.postgres import Postgres, open_pool
from app.core.tenants import TenantService

NEW_STEPS = {"parallel", "loop", "subflow", "window", "check"}
NEW_TRIGGER = {
    "exclude": [],
    "once_per": "",
    "once_minutes": 0,
    "cases_from": "",
    "timetable": None,
    "webhook": [],
}
# What only describes a playbook can go. What changes what it does cannot.
WORDS = ("owner", "evidence", "approval", "connectors", "manual_recovery", "max_hours")


def older(definition: dict[str, Any]) -> dict[str, Any] | None:
    """The same playbook for version 0.6, or nothing when it would do something else there."""
    trigger = dict(definition.get("trigger") or {})
    if any(s.get("type") in NEW_STEPS for s in definition["steps"].values()):
        return None
    if any(trigger.get(k, empty) != empty for k, empty in NEW_TRIGGER.items()) or definition.get(
        "evidence"
    ):
        return None
    return {
        **{k: v for k, v in definition.items() if k not in WORDS},
        "trigger": {k: v for k, v in trigger.items() if k not in NEW_TRIGGER},
    }


def prepare(pg: Postgres, *, really: bool) -> dict[str, list[Any]]:
    found: dict[str, list[Any]] = {"taken out of use": [], "runs stopped": []}
    plain = 0
    for row in pg.all(
        "SELECT id, name, status, version, data FROM config_records WHERE kind = 'playbook' AND status <> 'deleted' ORDER BY name"
    ):
        data = older(row["data"])
        if data is None:
            found["taken out of use"].append(
                {"name": row["name"], "status": row["status"], "playbook": row["data"]}
            )
            if really:
                with pg.tx() as c:
                    c.execute(
                        "UPDATE config_records SET status = 'deleted', version = version + 1, updated_by = 'rollback', updated_at = now() WHERE id = %s",
                        [row["id"]],
                    )
                    c.execute("INSERT INTO config_history (record_id, kind, name, version, status, data, change, actor) VALUES (%s, 'playbook', %s, %s, 'deleted', %s, 'deleted', 'rollback')",
                              [row["id"], row["name"], row["version"] + 1, Jsonb(row["data"])])  # fmt: skip
        elif data != row["data"]:
            plain += 1
            if really:
                pg.run(
                    "UPDATE config_records SET data = %s WHERE id = %s", [Jsonb(data), row["id"]]
                )
    for run in pg.all(
        "SELECT id, name, parent_id, definition FROM playbook_runs WHERE status IN ('running', 'waiting')"
    ):
        data = None if run["parent_id"] else older(run["definition"])
        if data is None:
            found["runs stopped"].append({"id": str(run["id"]), "name": run["name"]})
        if not really:
            continue
        if data is None:
            pg.run(
                "UPDATE playbook_runs SET status = 'stopped', result = 'Stopped for a way back to version 0.6.', finished_at = now(), wake_at = NULL WHERE id = %s",
                [run["id"]],
            )
        else:
            pg.run(
                "UPDATE playbook_runs SET definition = %s WHERE id = %s", [Jsonb(data), run["id"]]
            )
    return {**found, "made plain": [plain]}


def main(argv: list[str]) -> int:
    if argv not in ([], ["--yes"]):
        print(__doc__, file=sys.stderr)
        return 2
    settings, really = get_settings(), bool(argv)
    control, pool = Database(settings), open_pool(settings, size=2)
    originals: dict[str, Any] = {}
    try:
        for tenant in TenantService(control).active():
            found = originals[tenant.slug] = prepare(Postgres(pool, tenant.slug), really=really)
            for item in found["taken out of use"]:
                print(
                    f"{tenant.slug}: take the playbook {item['name']} out of use", file=sys.stderr
                )
            for item in found["runs stopped"]:
                print(f"{tenant.slug}: stop a run of {item['name']}", file=sys.stderr)
            print(
                f"{tenant.slug}: {len(found['taken out of use'])} playbooks out of use, {found['made plain'][0]} made plain, {len(found['runs stopped'])} runs stopped.",
                file=sys.stderr,
            )
    finally:
        control.close()
        pool.close()
    if really:
        print(json.dumps(originals, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
