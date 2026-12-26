"""Lines that running programs wrote on 26 December 2026, not lines from a manual.

A profile with "verified: real" has to be in this file. The programs ran on the computer of the
tests, so the addresses are local.
"""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import pytest

from app.siem.pipeline import Incoming, Pipeline, Source
from app.siem.profiles import PROFILES
from app.siem.schema import COLUMNS

NOW = datetime(2026, 12, 26, 15, 0, tzinfo=UTC)
LINES: list[tuple[str, str, dict[str, Any]]] = [
    # HAProxy 2.8.30. It leaves out the name of the host.
    ("haproxy", '<134>Dec 26 14:14:53 haproxy[11858]: 127.0.0.1:53908 [26/Dec/2026:14:14:53.649] web app/s1 0/0/0/4/4 200 482 - - ---- 1/1/0/0/0 0/0 "GET /ha.cfg HTTP/1.1"',
     {"outcome": "success", "http_status": 200, "url": "/ha.cfg", "host": "192.0.2.1"}),
    ("haproxy", '<134>Dec 26 14:14:53 haproxy[11858]: 127.0.0.1:53914 [26/Dec/2026:14:14:53.661] web web/<NOSRV> 0/-1/-1/-1/0 403 192 - - PR-- 1/1/0/0/0 0/0 "GET /admin HTTP/1.1"',
     {"outcome": "failure", "http_status": 403, "url": "/admin", "http_method": "GET"}),
    # Squid 6.14
    ("squid", "1798294496.678      1 127.0.0.1 TCP_MISS/200 571 GET http://127.0.0.1:18082/ha.cfg - HIER_DIRECT/127.0.0.1 application/octet-stream",
     {"outcome": "success", "dst_ip": "127.0.0.1"}),
    ("squid", "1798294496.685      0 127.0.0.1 TCP_DENIED/403 3382 GET http://files.bad.example/a.exe - HIER_NONE/- text/html",
     {"outcome": "failure", "domain": "files.bad.example"}),
    # dnsmasq 2.91
    ("dnsmasq", "Dec 26 14:14:57 dnsmasq[11952]: query[A] c2.bad.example from 127.0.0.1",
     {"action": "dns_query", "domain": "c2.bad.example", "src_ip": "127.0.0.1"}),
    ("dnsmasq", "Dec 26 14:14:57 dnsmasq[11952]: config c2.bad.example is 0.0.0.0",
     {"action": "dns_query", "domain": "c2.bad.example"}),
    # BIND 9.18.39
    ("bind", "26-Dec-2026 14:14:59.723 client @0x7f6a3132bd78 127.0.0.1#38592 (www.corp.example): query: www.corp.example IN A +E(0)K (127.0.0.1)",
     {"outcome": "success", "domain": "www.corp.example"}),
    ("bind", "26-Dec-2026 14:14:59.739 client @0x7f6a3132bd78 127.0.0.1#43936 (example.org): query failed (REFUSED) for example.org/IN/A at query.c:5706",
     {"outcome": "failure", "domain": "example.org"}),
    # MariaDB 11.4 with the plugin server_audit
    ("mariadb_audit", "20261226 14:15:00,33f3e19949ea,root,localhost,44,226,QUERY,shop,'CREATE USER IF NOT EXISTS \\'eve\\'@\\'%\\' IDENTIFIED BY *****',0",
     {"action": "account_changed", "category": "identity", "user": "root"}),
    ("mariadb_audit", "20261226 14:15:00,33f3e19949ea,root,localhost,44,226,WRITE,mysql,db,",
     {"action": "database_query", "outcome": "success"}),
    ("mariadb_audit", "20261226 14:15:00,33f3e19949ea,root,localhost,45,0,FAILED_CONNECT,,,1045",
     {"action": "logon", "outcome": "failure", "user": "root"}),
]  # fmt: skip


@pytest.mark.parametrize(("name", "line", "expected"), LINES)
def test_line(name: str, line: str, expected: dict[str, Any]) -> None:
    item = Incoming(line, NOW, "192.0.2.1", Source("x"))
    row = dict(zip(COLUMNS, Pipeline("t").process([item], UUID(int=0)).rows[0], strict=True))
    assert row["source_type"] == name
    assert {k: row[k] for k in expected} == expected
    assert (row["timestamp"].hour, row["parse_status"]) == (14, "parsed")


def test_only_these_profiles_claim_real_software() -> None:
    claimed = {p.name for p in PROFILES.by_id.values() if p.profile.verified == "real"}
    assert claimed == {name for name, _, _ in LINES}
