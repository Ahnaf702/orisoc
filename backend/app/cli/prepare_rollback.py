"""Makes the databases ready for version 0.5 again, before a way back to it.

Usage: python -m app.cli.prepare_rollback          show what would change
       python -m app.cli.prepare_rollback --yes    change it, and write the originals to stdout

Version 0.5 starts with the databases of 0.6 and passes over what it does not know. Some of that
protected something, so it is replaced by something that 0.5 understands, which is stricter:

- A rule that compares a field of a source, uses an expression or a list, or counts a field of a
  source is removed. 0.5 would read it in another way.
- Hosted language models are turned off. 0.5 knows no approvals.
- Accounts that see only some log sources or fields, and auditors, are turned off. 0.5 would show
  them everything, or nothing that makes sense.
- Cases in a compartment stay, and nobody sees them in 0.5: the database hides them.

Holds, lists, playbooks, tasks, tests of controls and the rest stay for the next upgrade. Nobody
enforces them in between: retention in 0.5 does not delete the copies of a hold.
"""

import json
import sys
from datetime import UTC, datetime
from typing import Any

from app.core.clickhouse import Database
from app.core.config import get_settings
from app.core.errors import ConflictError
from app.core.postgres import Postgres, open_pool
from app.core.tenants import TenantService, scoped
from app.services.users import UserService, UserUpdate
from app.siem.detections import ROLLBACK, Rule, RuleService
from app.siem.query import is_source_field, lists_of, parse_query, simple_terms


def _queries(rule: Rule) -> list[str]:
    logic = rule.logic
    if logic.type == "sequence":
        return [s.query for s in logic.steps]
    return [logic.query, logic.expected] if logic.type == "absence" else [logic.query]


def _fields(value: Any) -> set[str]:
    """The fields that a rule groups, joins or counts by."""
    if isinstance(value, list):
        return {name for item in value for name in _fields(item)}
    if not isinstance(value, dict):
        return set()
    found = {name for item in value.values() for name in _fields(item)}
    for key in ("group_by", "by", "field"):
        names = value.get(key) or []
        found |= {names} if isinstance(names, str) else set(names)
    return found


def judge(rule: Rule) -> str:
    """keep or remove"""
    if any(is_source_field(f) for f in _fields(rule.logic.model_dump())):
        return "remove"
    for query in _queries(rule):
        terms = parse_query(query)
        if lists_of(terms) or any(
            t.op == "=~" or (t.op != ":" and is_source_field(t.field)) for t in simple_terms(terms)
        ):
            return "remove"
    return "keep"


def prepare(rules: RuleService, *, really: bool) -> list[dict[str, Any]]:
    found = []
    for rule in rules.all():
        if judge(rule) == "keep":
            continue
        found.append({"what": "remove", "rule": rule.model_dump(mode="json")})
        if really:
            plain = rule.model_copy(
                update={"updated_by": ROLLBACK, "updated_at": datetime.now(UTC)}
            )
            rules._insert([plain], deleted=True)
    return found


def turn_off_models(pg: Postgres, *, really: bool) -> list[str]:
    names = [r["name"] for r in pg.all(
        "SELECT name FROM ai_providers WHERE NOT is_local AND is_enabled ORDER BY name")]  # fmt: skip
    if really:
        pg.run("UPDATE ai_providers SET is_enabled = false WHERE NOT is_local")
    return names


def turn_off_people(
    pg: Postgres, users: UserService, tenant: str, *, really: bool
) -> list[str]:  # fmt: skip
    """Those whose limits nobody would enforce."""
    people, roles = set[str](), {"auditor"}
    for row in pg.all(
        "SELECT data FROM config_records WHERE kind = 'scope' AND status <> 'deleted'"
    ):
        people |= {u.lower() for u in row["data"].get("users", [])}
        roles |= set(row["data"].get("roles", []))
    found = [u for u in users.all(tenant) if u.is_active and (u.email in people or u.role in roles)]
    for user in found if really else []:
        try:
            users.update(user.id, UserUpdate(is_active=False), tenant)
        except ConflictError as exc:
            print(f"{tenant}: {user.email} is still on. {exc.message}", file=sys.stderr)
    return sorted(u.email for u in found)


def main(argv: list[str]) -> int:
    if argv not in ([], ["--yes"]):
        print(__doc__, file=sys.stderr)
        return 2
    settings, really = get_settings(), bool(argv)
    control, pool = Database(settings), open_pool(settings, size=2)
    users, originals = UserService(control, settings), dict[str, Any]()
    try:
        for tenant in TenantService(control).active():
            db, pg = Database(scoped(settings, tenant.slug)), Postgres(pool, tenant.slug)
            found: dict[str, list[Any]] = {
                "rules": prepare(RuleService(db), really=really),
                "language models": turn_off_models(pg, really=really),
                "accounts": turn_off_people(pg, users, tenant.slug, really=really),
            }
            hidden = pg.one("SELECT count(*) AS n FROM cases WHERE compartment <> ''")
            db.close()
            originals[tenant.slug] = found
            for item in found["rules"]:
                print(f"{tenant.slug}: remove the rule {item['rule']['name']}", file=sys.stderr)
            for kind in ("language models", "accounts"):
                for name in found[kind]:
                    print(f"{tenant.slug}: turn off {name}", file=sys.stderr)
            print(f"{tenant.slug}: {len(found['rules'])} rules, {len(found['language models'])} hosted "
                  f"models, {len(found['accounts'])} accounts. {hidden['n'] if hidden else 0} cases in "
                  "compartments will not be visible.", file=sys.stderr)  # fmt: skip
    finally:
        control.close()
        pool.close()
    if really:
        print(json.dumps(originals, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
