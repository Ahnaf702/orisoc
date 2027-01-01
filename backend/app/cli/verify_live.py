"""Checks connections to real products. It reads, and changes nothing.

Usage: python -m app.cli.verify_live                 what is set up, and what was never checked
       python -m app.cli.verify_live --run [NAME]    asks each one, or the one with this name
       python -m app.cli.verify_live --run --tenant acme

In the containers: docker compose exec backend python -m app.cli.verify_live --run

A connection that answers here works with the product as it is today. That is more than a test with
a simulator, and less than using it: for an archive only the list of objects is read, and for a
service desk a ticket that has a link. Each result goes to the audit log as "live.verify".
Ends with 1 when one of them failed.
"""

import argparse
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime

from app.api.deps import Services, build_services
from app.core.config import get_settings
from app.core.errors import AppError
from app.siem.holds import ArchiveTarget
from app.siem.object_storage import S3
from app.siem.outside import Outside

Check = Callable[[], str]


def _archive(services: Services, target: ArchiveTarget) -> str:
    store = services.archives._open(target)
    try:
        if isinstance(store, S3):
            return f"The bucket answers, {len(store.list(target.folder.strip('/'), most=5))} objects were listed."
        store.size("")
        return "The folder exists."
    finally:
        store.close()


def _directory(services: Services) -> str:
    s = services.platform.sign_in.policy(services.tenant).directory
    secret = services.credentials.value(s.credential) or ""
    connection = services.platform.directory._open(s, s.bind_dn, secret)
    try:
        if not connection.bind():
            raise AppError("The directory refused the account of OriSOC.")
        return "The directory accepts the account of OriSOC over an encrypted connection."
    finally:
        connection.unbind()


def _fleet(services: Services, address: str, credential: str) -> str:
    secret = services.credentials.value(credential) or ""
    outside = Outside("Fleet", address, {"Authorization": f"Bearer {secret}"})
    try:
        found = outside.send("GET", "/api/v1/fleet/hosts", query={"per_page": "1"})
        return f"Fleet answers, {len(found.get('hosts') or [])} computer was listed."
    finally:
        outside.close()


def _desk(services: Services, name: str) -> str:
    desk = services.desks.desks.named(name)
    assert desk is not None  # noqa: S101
    row = services.pg.one(
        "SELECT external_id FROM ticket_links WHERE desk = %s AND external_id <> '' LIMIT 1", [name]
    )
    if row is None:
        raise AppError("There is no ticket with a link yet, and this command makes none.")
    client = services.desks.open(desk.data)
    try:
        return f"Ticket {row['external_id']} was read: {client.read(row['external_id']).state}."
    finally:
        client.close()


def checks(services: Services) -> dict[str, Check]:
    """Everything that is turned on."""
    found: dict[str, Check] = {}
    for provider in services.ai.providers():
        if provider.is_enabled:

            def ask(number: object = provider.id) -> str:
                result = services.ai.test(number, "live check")  # type: ignore[arg-type]
                if not result["ok"]:
                    raise AppError(str(result["message"]))
                return str(result["message"])

            found[f"language model {provider.name}"] = ask
    for record in services.archives.targets.all():
        if record.data.is_enabled:
            found[f"archive {record.name}"] = lambda t=record.data: _archive(services, t)  # type: ignore[misc]
    for desk in services.desks.desks.all():
        if desk.data.is_enabled:
            found[f"service desk {desk.name}"] = lambda n=desk.name: _desk(services, n)  # type: ignore[misc]
    for connection in services.endpoints.connections.all():
        if connection.data.is_enabled:
            found[f"endpoints {connection.name}"] = (
                lambda a=connection.data.address, c=connection.data.credential: _fleet(
                    services, a, c
                )  # type: ignore[misc]
            )
    if services.platform.sign_in.policy(services.tenant, fresh=True).directory.is_enabled:
        found["directory"] = lambda: _directory(services)
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description="Checks connections to real products.")
    parser.add_argument("name", nargs="?", default="")
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--tenant", default="default")
    options = parser.parse_args()
    platform = build_services(get_settings()).platform
    try:
        services = platform.services(options.tenant)
        found = {n: c for n, c in checks(services).items() if options.name.lower() in n.lower()}
        if not found:
            print("No connection of this kind is turned on. Set one up in the console first.")
            return 1 if options.run else 0
        failed = 0
        for name, check in found.items():
            if not options.run:
                row = services.db.query(
                    f"SELECT max(ts), argMax(toString(outcome), ts) FROM {services.db.app}.audit_log WHERE "
                    "action = 'live.verify' AND resource = {n:String} HAVING count() > 0", {"n": name},
                    account="rw").rows  # fmt: skip
                print(
                    f"{name}: "
                    + (
                        f"checked {row[0][0]:%Y-%m-%d %H:%M} UTC, {row[0][1]}"
                        if row
                        else "never checked"
                    )
                )
                continue
            started = time.perf_counter()
            try:
                text, good = check(), True
            except AppError as exc:
                text, good = exc.message, False
            except Exception as exc:  # the product can answer with anything
                text, good = f"{type(exc).__name__}", False
            failed += not good
            services.audit.record("live.verify", outcome="success" if good else "failure", actor_email="operator",
                                  resource=name, details={"text": text})  # fmt: skip
            print(
                f"{'OK    ' if good else 'FAILED'} {name}: {text} ({time.perf_counter() - started:.1f} s)"
            )
        if options.run:
            print(
                f"{len(found) - failed} of {len(found)} work, {datetime.now(UTC):%Y-%m-%d %H:%M} UTC."
            )
        return 1 if failed else 0
    finally:
        platform.close()


if __name__ == "__main__":
    sys.exit(main())
