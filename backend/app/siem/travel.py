"""Sign-ins that are too far apart for one person.

The places come from a list of networks that the organization provides. OriSOC has none of its own
and asks nobody. A sign-in counts only when its place is known well enough, and these do not count:

* networks that are marked as trusted, because many people share them;
* networks that are marked as VPN: they say where the exit is, and not where the person is;
* two places that are closer than what the list can tell apart.

Two sessions from two places at the same time are the clearest case, and are named as such.
"""

import csv
import io
import ipaddress
import math
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import NAMESPACE_URL, uuid5

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.clickhouse import Database
from app.core.errors import BadRequestError
from app.core.postgres import Postgres
from app.siem.alerts import Alert, AlertService, Evidence
from app.siem.query import field_query

RULE_ID = uuid5(NAMESPACE_URL, "orisoc:impossible-travel")
RULE_NAME = "Impossible travel"
SPEED = 900.0  # km an hour, an airliner
MIN_DISTANCE = 400.0  # km
MAX_ACCURACY = 300  # km; what is less certain says nothing
SAME_TIME = timedelta(minutes=10)
LOOK_BACK = timedelta(hours=24)
MAX_NETWORKS = 1_000_000
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class Place(BaseModel):
    model_config = ConfigDict(extra="forbid")
    network: str = Field(max_length=60)
    country: str = Field(default="", max_length=60)
    city: str = Field(default="", max_length=120)
    latitude: float | None = Field(default=None, ge=-90, le=90)
    longitude: float | None = Field(default=None, ge=-180, le=180)
    accuracy_km: int = Field(default=100, ge=0, le=20_000)
    role: Literal["", "trusted", "vpn"] = ""

    @model_validator(mode="after")
    def _both(self) -> "Place":
        ipaddress.ip_network(self.network)
        if (self.latitude is None) != (self.longitude is None):
            raise ValueError("a place needs both latitude and longitude")
        if self.latitude is None and not self.role:
            raise ValueError("a network without a place needs the role trusted or vpn")
        return self


@dataclass(frozen=True)
class SignIn:
    at: datetime
    address: str
    place: Place


def distance(a: Place, b: Place) -> float:
    """Kilometers along the surface, less what both places may be off."""
    lat1, lon1, lat2, lon2 = (
        math.radians(v or 0) for v in (a.latitude, a.longitude, b.latitude, b.longitude)
    )
    half = (
        math.sin((lat2 - lat1) / 2) ** 2
        + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    )
    full = 2 * 6371 * math.asin(min(1, math.sqrt(half)))
    return max(0.0, full - a.accuracy_km - b.accuracy_km)


def impossible(before: SignIn, after: SignIn) -> tuple[str, float, float] | None:
    """What is wrong with two sign-ins of one person, the distance and the speed it would need."""
    apart = distance(before.place, after.place)
    if apart < MIN_DISTANCE:
        return None
    passed = abs((after.at - before.at).total_seconds()) / 3600
    speed = apart / max(passed, 1 / 60)
    if speed <= SPEED:
        return None
    return ("simultaneous" if after.at - before.at <= SAME_TIME else "travel"), apart, speed


class TravelService:
    def __init__(self, pg: Postgres, db: Database, alerts: AlertService) -> None:
        self.pg, self.db, self.alerts = pg, db, alerts

    def places(self, limit: int = 500) -> dict[str, Any]:
        rows = self.pg.all(
            "SELECT network::text AS network, country, city, latitude, longitude, accuracy_km, role "
            "FROM geo_networks ORDER BY role DESC, network LIMIT %s", [limit])  # fmt: skip
        total = self.pg.one("SELECT count(*) AS n FROM geo_networks")
        return {"total": total["n"] if total else 0, "places": rows}

    def load(self, text: str, *, replace: bool) -> int:
        """A table with the columns of Place, as people export it from their address plan."""
        places = []
        for number, row in enumerate(csv.DictReader(io.StringIO(text)), start=2):
            values = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            try:
                places.append(Place(**{k: v for k, v in values.items() if v}))
            except ValueError as exc:
                raise BadRequestError(f"Line {number} is not valid: {str(exc)[:200]}") from exc
            if len(places) > MAX_NETWORKS:
                raise BadRequestError(f"Use at most {MAX_NETWORKS:,} networks.")
        if not places:
            raise BadRequestError("The file holds no networks.")
        with self.pg.tx() as c:
            if replace:
                c.execute("DELETE FROM geo_networks")
            c.executemany(
                "INSERT INTO geo_networks (network, country, city, latitude, longitude, "
                "accuracy_km, role) VALUES (%(network)s, %(country)s, %(city)s, %(latitude)s, "
                "%(longitude)s, %(accuracy_km)s, %(role)s) ON CONFLICT (tenant, network) DO UPDATE "
                "SET country = excluded.country, city = excluded.city, latitude = "
                "excluded.latitude, longitude = excluded.longitude, accuracy_km = "
                "excluded.accuracy_km, role = excluded.role",
                [p.model_dump() for p in places],
            )
        return len(places)

    def locate(self, addresses: list[str]) -> dict[str, Place]:
        """The smallest network that holds each address."""
        rows = self.pg.all(
            "SELECT DISTINCT ON (a) a, network::text AS network, country, city, latitude, "
            "longitude, accuracy_km, role FROM unnest(%s::text[]) AS a JOIN geo_networks "
            "ON a::inet <<= network ORDER BY a, masklen(network) DESC", [addresses])  # fmt: skip
        return {r["a"]: Place(**{k: v for k, v in r.items() if k != "a"}) for r in rows}

    def check(self, minutes: int = 15, now: datetime | None = None) -> list[Alert]:
        """Compares the sign-ins of the last minutes with the one before each of them."""
        if not self.pg.one("SELECT 1 AS x FROM geo_networks LIMIT 1"):
            return []
        now = now or datetime.now(UTC)
        kind = "DateTime64(3, 'UTC')"
        rows = self.db.query(
            f"SELECT user, groupArray((timestamp, src_ip)) FROM (SELECT user, timestamp, src_ip "
            f"FROM {self.db.analytics}.security_events WHERE action = 'logon' "
            f"AND outcome = 'success' AND user != '' AND src_ip != '' "
            f"AND timestamp > {{a:{kind}}} AND timestamp <= {{c:{kind}}} ORDER BY timestamp LIMIT 500000) "
            f"GROUP BY user HAVING uniq(src_ip) > 1 AND max(timestamp) > {{b:{kind}}}",
            {"a": now - LOOK_BACK, "b": now - timedelta(minutes=minutes), "c": now},
        ).rows  # fmt: skip
        places = self.locate(sorted({ip for _, found in rows for _, ip in found}))
        created = []
        for user, found in rows:
            last: SignIn | None = None
            for at, address in sorted(found):
                place = places.get(address)
                if (place is None or place.role or place.latitude is None
                        or place.accuracy_km > MAX_ACCURACY):  # fmt: skip
                    continue
                current = SignIn(at, address, place)
                if last and at > now - timedelta(minutes=minutes) and (
                    found_wrong := impossible(last, current)
                ):  # fmt: skip
                    alert = self._alert(user, last, current, *found_wrong)
                    if alert:
                        created.append(alert)
                last = current
        return created

    def _alert(
        self, user: str, before: SignIn, after: SignIn, kind: str, apart: float, speed: float
    ) -> Alert | None:
        """The same pair gives the same id, so a second run raises nothing again."""
        number = uuid5(RULE_ID, f"{user}|{before.address}|{after.address}|{after.at.isoformat()}")
        if self.alerts.many([number]):
            return None
        names = [f"{p.place.city or p.place.country or p.place.network}" for p in (before, after)]
        gap = after.at - before.at
        what = (f"{gap.total_seconds() / 60:.0f} minutes apart" if kind == "simultaneous" else
                f"{gap.total_seconds() / 3600:.1f} hours apart, which needs {speed:,.0f} km an hour")  # fmt: skip
        now = datetime.now(UTC)
        alert = Alert(
            id=number, rule_id=RULE_ID, rule_name=RULE_NAME,
            title=f"{user} signed in from {names[0]} and {names[1]}",
            description=(
                f"Two sign-ins of {user} are at least {apart:,.0f} km and {what}. Places come from "
                f"the list of networks, correct to {before.place.accuracy_km} and "
                f"{after.place.accuracy_km} km. A VPN that is not in the list looks the same."
            ),
            severity="high" if kind == "simultaneous" else "medium", status="new",
            group_key=user, mitre=["T1078"], first_seen=before.at, last_seen=after.at,
            event_count=2, src_ip=after.address, user=user,
            entities={"user": [user], "src_ip": [before.address, after.address]},
            evidence=[Evidence(
                label=f"Sign-in from {name}", start=s.at, end=s.at, count=1,
                query=f"action:logon outcome:success {field_query('user', user)} "
                      f"{field_query('src_ip', s.address)}",
            ) for name, s in zip(names, (before, after), strict=True)],
            confidence=70 if kind == "simultaneous" else 55,
            risk_score=70 if kind == "simultaneous" else 50, created_at=now, updated_at=now,
        )  # fmt: skip
        self.alerts.write(alert)
        return alert
