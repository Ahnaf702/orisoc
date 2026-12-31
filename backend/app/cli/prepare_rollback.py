"""Makes the detection rules readable for version 0.4 again, before a way back to it.

Usage: python -m app.cli.prepare_rollback          show what would change
       python -m app.cli.prepare_rollback --yes    change it, and write the originals to stdout

Version 0.4 does not know urgent rules, exceptions, the origin of imported rules, and alternatives
in brackets. A rule that uses one of the first three loses it. When it had exceptions, it is also
turned off, because without them it would raise alerts that people had ruled out. A rule with
brackets is removed. Everything else in the databases stays: version 0.4 passes over it.
"""

import json
import sys
from datetime import UTC, datetime
from typing import Any

from app.core.clickhouse import Database
from app.core.config import get_settings
from app.core.tenants import TenantService, scoped
from app.siem.detections import NEW_FIELDS, Rule, RuleInput, RuleService
from app.siem.query import Group, parse_query


def _queries(rule: Rule) -> list[str]:
    logic = rule.logic
    if logic.type == "sequence":
        return [s.query for s in logic.steps]
    return [logic.query, logic.expected] if logic.type == "absence" else [logic.query]


def judge(rule: Rule) -> str:
    """keep, change, turn off or remove"""
    if any(isinstance(t, Group) for q in _queries(rule) for t in parse_query(q)):
        return "remove"
    if rule.exceptions:
        return "turn off"
    blank = RuleInput(name="blank", severity="low", logic=rule.logic)
    return "change" if any(getattr(rule, n) != getattr(blank, n) for n in NEW_FIELDS) else "keep"


def prepare(rules: RuleService, *, really: bool) -> list[dict[str, Any]]:
    found = []
    for rule in rules.all():
        what = judge(rule)
        if what == "keep":
            continue
        found.append({"what": what, "rule": rule.model_dump(mode="json")})
        if not really:
            continue
        plain = rule.model_copy(update={
            "evaluation": "scheduled", "origin": {}, "exceptions": [], "updated_by": "rollback",
            "updated_at": datetime.now(UTC),
            "is_enabled": rule.is_enabled and what == "change",
        })  # fmt: skip
        rules._insert([plain], deleted=what == "remove")
    return found


def main(argv: list[str]) -> int:
    if argv not in ([], ["--yes"]):
        print(__doc__, file=sys.stderr)
        return 2
    settings = get_settings()
    control, originals = Database(settings), {}
    for tenant in TenantService(control).active():
        db = Database(scoped(settings, tenant.slug))
        found = prepare(RuleService(db), really=bool(argv))
        originals[tenant.slug] = found
        db.close()
        for item in found:
            print(f"{tenant.slug}: {item['what']}: {item['rule']['name']}", file=sys.stderr)
        print(f"{tenant.slug}: {len(found)} rules", file=sys.stderr)
    control.close()
    if argv:
        print(json.dumps(originals, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
