"""Web servers, databases and Suricata."""

import contextlib
import re
from datetime import UTC, datetime

from app.siem import patterns
from app.siem.parsers.base import (
    Envelope,
    Parsed,
    Parser,
    Record,
    base,
    parse_time,
    pick,
    register,
)  # fmt: skip

_ACCESS = patterns.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>.*?) \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]{3,10}) '
    r'(?P<url>\S+)(?: HTTP/[\d.]+)?" (?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)")?'
)


@register
class WebAccessParser(Parser):
    name, title = "web", "nginx and Apache access logs, nginx error log"
    vendor, product = "Web server", "Access log"
    sample = (
        '203.0.113.45 - - [25/Dec/2026:10:15:00 +0000] "GET /index.php?id=1%20UNION%20SELECT%201 '
        'HTTP/1.1" 403 153 "-" "sqlmap/1.8"'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is None and bool(_ACCESS.match(message) or _NGINX_ERROR.match(message))

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if error := _NGINX_ERROR.match(message):
            return self._error(error, env)
        match = _ACCESS.match(message)
        if not match:
            return None
        event = base(env, self, "")
        stamp = env.timestamp
        with contextlib.suppress(ValueError):  # keep the time of the syslog header
            stamp = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
        status = int(match["status"])
        event.update(
            timestamp=stamp, category="web", action="web_request", src_ip=match["ip"],
            user=match["user"], http_method=match["method"], url=match["url"], http_status=status,
            bytes_in=match["bytes"], user_agent=match["agent"], protocol="http",
            outcome="success" if status < 400 else "failure", severity="informational",
            message=f"{match['method']} {match['url'][:300]} {status}",
            fields={"referrer": match["referrer"]},
        )  # fmt: skip
        return event

    def _error(self, match: re.Match[str], env: Envelope) -> Parsed:
        event = base(env, self, match["text"])
        client = patterns.search(r", client: ([^,]+)", match["text"])
        request = patterns.search(r', request: "(\S+) (\S+)', match["text"])
        event.update(
            timestamp=parse_time(match["time"].replace("/", "-"), env.zone) or env.timestamp,
            category="web", action="other", outcome="failure", product="Error log",
            src_ip=client[1] if client else "", http_method=request[1] if request else "",
            url=request[2] if request else "", event_code=match["level"],
            severity={"emerg": "critical", "alert": "critical", "crit": "high", "error": "low",
                      "warn": "low"}.get(match["level"], "informational"),
        )  # fmt: skip
        return event


_NGINX_ERROR = patterns.compile(
    r"(?s)^(?P<time>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?P<level>[a-z]+)\] \d+#\d+: (?P<text>.*)$"
)
_PG = patterns.compile(
    r"(?s)^(?:(?P<time>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?) (?P<zone>\S+) )?\[(?P<pid>\d+)(?:-\d+)?\]"
    r"(?: (?:user=)?(?P<user>[^@,\s:]+)(?:@|,db=)(?P<db>[^,\s:]+)(?:[,:]\S*)?)?:? +"
    r"(?P<level>LOG|FATAL|ERROR|WARNING|PANIC|NOTICE|DETAIL|HINT|STATEMENT): +(?P<text>.*)$",
)


@register
class PostgresParser(Parser):
    name, title = "postgresql", "PostgreSQL server log"
    vendor, product = "PostgreSQL", "PostgreSQL"
    sample = (
        "2026-12-25 10:15:00.123 UTC [4021] app@orders FATAL:  password authentication failed for "
        'user "app"'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is None and (env.program.startswith("postgres") or bool(_PG.match(message)))

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        match = _PG.match(message)
        if not match:
            return None
        text = match["text"]
        event = base(env, self, text)
        stamp = env.timestamp
        if match["time"]:
            stamp = parse_time(match["time"], UTC if match["zone"] in ("UTC", "GMT") else env.zone)
        event.update(
            timestamp=stamp, process="postgres", category="database", user=match["user"],
            severity={"FATAL": "medium", "PANIC": "critical", "ERROR": "low"}.get(
                match["level"], "informational"),
            event_code=match["level"], fields={"database": match["db"]},
        )  # fmt: skip
        if found := patterns.search(r'authentication failed for user "([^"]+)"', text):
            event.update(
                category="authentication", action="logon", outcome="failure", user=found[1]
            )
        elif found := patterns.search(r"connection authorized: user=(\S+)", text):
            event.update(
                category="authentication", action="logon", outcome="success", user=found[1]
            )
        elif found := patterns.search(r"connection received: host=(\S+)(?: port=(\d+))?", text):
            event.update(category="network", action="connection_allowed", src_ip=found[1],
                         src_port=found[2])  # fmt: skip
        elif patterns.match(
            r"(?:statement|execute [^:]*|AUDIT|duration: [\d.]+ ms\s+statement): ?", text
        ):
            statement = text.split(":", 1)[1].strip()
            event.update(action="database_query", outcome="success", command_line=statement)
            if patterns.match(r"(?i)(alter|create|drop) (role|user)|grant |revoke ", statement):
                event.update(category="identity", action="account_changed", severity="low")
        elif match["level"] in ("ERROR", "FATAL"):
            event["outcome"] = "failure"
        return event


_MYSQL = patterns.compile(
    r"(?s)^(?P<time>\d{4}-\d\d-\d\dT\S+)\s+(?P<thread>\d+)\s+\[(?P<level>\w+)\]\s*"
    r"(?:\[(?P<code>MY-\d+)\]\s*)?(?:\[(?P<part>\w+)\]\s*)?(?P<text>.*)$",
)


@register
class MySqlParser(Parser):
    name, title = "mysql", "MySQL and MariaDB error log"
    vendor, product = "MySQL", "MySQL"
    sample = (
        "2026-12-25T10:15:00.123456Z 4021 [Note] [MY-010926] [Server] Access denied for user "
        "'root'@'203.0.113.45' (using password: YES)"
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is None and bool(_MYSQL.match(message))

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        match = _MYSQL.match(message)
        if not match:
            return None
        event = base(env, self, match["text"])
        event.update(
            timestamp=parse_time(match["time"], env.zone) or env.timestamp, category="database",
            process="mysqld", event_code=match["code"],
            severity={"ERROR": "medium", "Warning": "low"}.get(match["level"], "informational"),
        )  # fmt: skip
        if found := patterns.search(r"Access denied for user '([^']*)'@'([^']*)'", match["text"]):
            event.update(category="authentication", action="logon", outcome="failure",
                         user=found[1], src_ip=found[2], severity="low")  # fmt: skip
        return event


@register
class SuricataParser(Parser):
    name, title = "suricata", "Suricata EVE JSON"
    vendor, product = "OISF", "Suricata"
    sample = (
        '{"timestamp": "2026-12-25T10:15:00.123456+0000", "event_type": "alert", '
        '"src_ip": "203.0.113.45", "src_port": 44321, "dest_ip": "10.0.1.10", "dest_port": 80, '
        '"proto": "TCP", "alert": {"action": "allowed", "signature_id": 2010935, '
        '"signature": "ET SCAN Suspicious inbound to MSSQL port 1433", '
        '"category": "Potentially Bad Traffic", "severity": 2}}'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return (
            record is not None
            and "event_type" in record
            and ("src_ip" in record or "flow_id" in record)
        )

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None:
            return None
        kind = str(record.get("event_type"))
        event = base(env, self, f"Suricata {kind} event")
        event.update(
            timestamp=parse_time(record.get("timestamp"), env.zone), event_code=kind, process="",
            host=pick(record, "host") or env.host or env.sender, category="network",
            src_ip=record.get("src_ip"), src_port=record.get("src_port"),
            dst_ip=record.get("dest_ip"), dst_port=record.get("dest_port"),
            protocol=record.get("proto"), severity="informational", outcome="unknown",
            fields={"flow_id": record.get("flow_id"), "app_proto": record.get("app_proto")},
        )  # fmt: skip
        if kind == "alert":
            level = {1: "high", 2: "medium", 3: "low"}.get(pick(record, "alert.severity"), "low")
            event.update(
                category="threat", action="threat_detected", severity=level,
                rule_name=pick(record, "alert.signature"), message=pick(record, "alert.signature"),
                event_code=pick(record, "alert.signature_id"),
                outcome="failure" if pick(record, "alert.action") == "blocked" else "success",
            )  # fmt: skip
        elif kind == "dns":
            event.update(category="dns", action="dns_query",
                         domain=pick(record, "dns.rrname", "dns.queries.0.rrname"))  # fmt: skip
        elif kind == "http":
            event.update(
                category="web", action="web_request", domain=pick(record, "http.hostname"),
                url=pick(record, "http.url"), http_method=pick(record, "http.http_method"),
                http_status=pick(record, "http.status"),
                user_agent=pick(record, "http.http_user_agent"),
            )  # fmt: skip
        elif kind == "tls":
            event["domain"] = pick(record, "tls.sni")
        elif kind == "flow":
            event.update(action="connection_closed", bytes_out=pick(record, "flow.bytes_toserver"),
                         bytes_in=pick(record, "flow.bytes_toclient"))  # fmt: skip
        return event
