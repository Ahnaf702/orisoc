"""Network analytics over everything that knows a source and a destination: flows and firewalls."""

from datetime import datetime, timedelta
from typing import Any

from app.core.clickhouse import Database
from app.core.postgres import Postgres
from app.services.semantic import TimeRange, buckets, choose_interval

_STEPS = {"minute": "toStartOfMinute", "five_minutes": "toStartOfFiveMinutes",
          "hour": "toStartOfHour", "day": "toStartOfDay", "week": "toMonday"}  # fmt: skip
RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 69: "TFTP", 135: "RPC", 139: "NetBIOS", 161: "SNMP", 445: "SMB",
    512: "rexec", 513: "rlogin", 514: "rsh", 1433: "SQL Server", 1521: "Oracle", 1900: "SSDP",
    2049: "NFS", 3306: "MySQL", 3389: "Remote desktop", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB", 102: "S7",
    502: "Modbus", 2404: "IEC 104", 20000: "DNP3", 44818: "EtherNet/IP",
}  # fmt: skip


class NetworkService:
    def __init__(self, db: Database, pg: Postgres) -> None:
        self.db = db
        self.pg = pg
        self.table = f"{db.analytics}.security_events AS e"

    def _rows(self, select: str, r: TimeRange, tail: str, **more: Any) -> list[dict[str, Any]]:
        return self.db.query(
            f"SELECT {select} FROM {self.table} WHERE e.category = 'network' "
            "AND e.timestamp >= {start:DateTime64(3, 'UTC')} "
            f"AND e.timestamp < {{end:DateTime64(3, 'UTC')}} {tail}",
            {"start": r.start, "end": r.end, **more},
        ).dicts()

    def overview(self, r: TimeRange) -> dict[str, Any]:
        interval = choose_interval(r, None)
        step = _STEPS[interval]
        trend = self._rows(
            f"toDateTime({step}(toDateTime(e.timestamp, 'UTC')), 'UTC') AS bucket, "
            "sumIf(e.bytes_out + e.bytes_in, e.direction = 'outbound') AS outbound, "
            "sumIf(e.bytes_out + e.bytes_in, e.direction = 'inbound') AS inbound, "
            "sumIf(e.bytes_out + e.bytes_in, e.direction = 'internal') AS internal, "
            "countIf(e.action = 'connection_denied') AS denied", r,
            "GROUP BY bucket ORDER BY bucket")  # fmt: skip
        by_bucket = {row["bucket"]: row for row in trend}
        axis = buckets(r, interval)
        names = ("outbound", "inbound", "internal", "denied")
        totals = self._rows(
            "count() AS connections, sum(e.bytes_out + e.bytes_in) AS bytes, "
            "uniqIf(e.src_ip, e.direction IN ('outbound', 'internal')) AS devices, "
            "uniqIf(e.dst_ip, e.direction = 'outbound') AS destinations, "
            "countIf(e.action = 'connection_denied') AS denied, "
            "countIf(e.threat_indicator != '') AS known_bad", r, "")[0]  # fmt: skip
        ports = "{ports:Array(UInt16)}"
        risky = self._rows(
            "e.dst_port AS port, e.direction AS direction, count() AS connections, "
            "uniq(e.src_ip) AS sources, uniq(e.dst_ip) AS targets", r,
            f"AND e.dst_port IN {ports} AND e.direction IN ('outbound', 'inbound') "
            "AND e.outcome = 'success' GROUP BY port, direction ORDER BY connections DESC LIMIT 20",
            ports=list(RISKY_PORTS))  # fmt: skip
        return {
            "range": r, "interval": interval, "buckets": axis, "totals": totals,
            "series": {n: [int(by_bucket[b][n]) if b in by_bucket else 0 for b in axis]
                       for n in names},
            "talkers": self._top("src_ip", r, "e.direction IN ('outbound', 'internal')"),
            "destinations": self._top("dst_ip", r, "e.direction = 'outbound'"),
            "protocols": self._rows(
                "if(e.protocol = '', 'unknown', e.protocol) AS name, count() AS connections, "
                "sum(e.bytes_out + e.bytes_in) AS bytes", r,
                "GROUP BY name ORDER BY connections DESC LIMIT 10"),
            "ports": self._rows(
                "e.dst_port AS port, count() AS connections, sum(e.bytes_out + e.bytes_in) AS "
                "bytes, uniq(e.src_ip) AS sources", r,
                "AND e.dst_port != 0 GROUP BY port ORDER BY connections DESC LIMIT 12"),
            "risky": [{**row, "service": RISKY_PORTS[row["port"]]} for row in risky],
            "scanners": self._scanners(r), "known_bad": self._known_bad(r),
            "new_devices": self._new_devices(r.start),
        }  # fmt: skip

    def _top(self, column: str, r: TimeRange, condition: str) -> list[dict[str, Any]]:
        other = "dst_ip" if column == "src_ip" else "src_ip"
        return self._rows(
            f"e.{column} AS address, count() AS connections, sum(e.bytes_out + e.bytes_in) AS "
            f"bytes, uniq(e.{other}) AS peers, any(e.dst_country) AS country", r,
            f"AND {condition} AND address != '' GROUP BY address "
            "ORDER BY bytes DESC, connections DESC LIMIT 10")  # fmt: skip

    def _scanners(self, r: TimeRange) -> list[dict[str, Any]]:
        """Addresses that touched many ports or many targets within one hour."""
        return self._rows(
            "e.src_ip AS address, toStartOfHour(e.timestamp) AS hour, uniqExact(e.dst_port) AS "
            "ports, uniqExact(e.dst_ip) AS targets, count() AS connections, "
            "countIf(e.action = 'connection_denied') AS denied", r,
            "AND e.src_ip != '' GROUP BY address, hour HAVING ports >= 25 OR targets >= 100 "
            "ORDER BY ports + targets DESC LIMIT 1 BY address LIMIT 15")  # fmt: skip

    def _known_bad(self, r: TimeRange) -> list[dict[str, Any]]:
        return self._rows(
            "e.threat_indicator AS indicator, any(e.threat_source) AS source, "
            "max(e.threat_score) AS score, count() AS connections, uniq(e.src_ip) AS devices, "
            "sum(e.bytes_out) AS bytes", r,
            "AND e.threat_indicator != '' GROUP BY indicator ORDER BY connections DESC LIMIT 15"
        )  # fmt: skip

    def _new_devices(self, start: datetime) -> list[dict[str, Any]]:
        return self.pg.all(
            "SELECT id, name, source, first_seen, last_seen FROM assets WHERE NOT is_confirmed "
            "AND first_seen >= %s ORDER BY first_seen DESC LIMIT 20", [start - timedelta(days=1)]
        )  # fmt: skip

    def relations(self, r: TimeRange, address: str = "", limit: int = 60) -> dict[str, Any]:
        """Who talks to whom. With an address, only its own connections."""
        condition, more = "AND e.src_ip != '' AND e.dst_ip != ''", {}
        if address:
            condition += " AND (e.src_ip = {a:String} OR e.dst_ip = {a:String})"
            more = {"a": address}
        links = self._rows(
            "e.src_ip AS source, e.dst_ip AS target, count() AS connections, "
            "sum(e.bytes_out + e.bytes_in) AS bytes, arraySort(groupUniqArray(6)(e.dst_port)) AS "
            "ports, any(e.direction) AS direction, max(e.threat_score) AS threat", r,
            f"{condition} GROUP BY source, target ORDER BY threat DESC, bytes DESC, "
            f"connections DESC LIMIT {int(limit)}", **more)  # fmt: skip
        addresses = sorted({x for link in links for x in (link["source"], link["target"])})
        names = {
            ip: row["name"]
            for row in self.pg.all(
                "SELECT name, ip_addresses FROM assets WHERE ip_addresses && %s", [addresses]
            )
            for ip in row["ip_addresses"]
        }
        return {"links": links, "names": names}
