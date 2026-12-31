"""Network flows, SNMP traps, routing, and the in-memory search."""

import contextlib
import socket
import struct
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.siem import snmp
from app.siem.flows import FlowDecoder, FlowError
from app.siem.matcher import compile_query
from app.siem.pipeline import Incoming, Pipeline
from app.siem.routing import RoutingInput, RoutingRule
from app.siem.schema import COLUMNS

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
SECONDS = int(NOW.timestamp())
A, B = socket.inet_aton("10.0.5.20"), socket.inet_aton("203.0.113.7")


def v5(count: int = 1, sampling: int = 0) -> bytes:
    header = struct.pack("!HHIIIIBBH", 5, count, 100_000, SECONDS, 0, 1, 0, 0, sampling)
    record = struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH", A, B, b"\0" * 4, 1, 2, 10, 5000, 90_000, 95_000,
                         51515, 443, 0, 0x1B, 6, 0, 0, 0, 24, 24, 0)  # fmt: skip
    return header + record * count


V9_TEMPLATE = struct.pack("!HHHH", 0, 8 + 7 * 4, 256, 7) + b"".join(
    struct.pack("!HH", *f) for f in ((8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4))
)
V9_DATA = (
    struct.pack("!HH", 256, 4 + 24)
    + A
    + B
    + struct.pack("!HHBII", 51515, 53, 17, 900, 3)
    + b"\0" * 3
)


def v9(*sets: bytes) -> bytes:
    return struct.pack("!HHIIII", 9, len(sets), 1000, SECONDS, 1, 7) + b"".join(sets)


def test_netflow_v5() -> None:
    flow = FlowDecoder().decode(v5(), "10.0.0.1")[0]
    assert (flow["src_ip"], flow["dst_ip"], flow["dst_port"]) == ("10.0.5.20", "203.0.113.7", 443)
    assert (flow["bytes"], flow["protocol"], flow["duration_ms"]) == (5000, 6, 5000)
    assert flow["end"] == "2026-12-25T11:59:55+00:00"
    sampled = FlowDecoder().decode(v5(sampling=0x4000 | 100), "10.0.0.1")[0]
    assert sampled["bytes"] == 500_000, "a sampled flow stands for all of them"


def test_netflow_v9_needs_its_template_from_the_same_exporter() -> None:
    decoder = FlowDecoder()
    assert decoder.decode(v9(V9_DATA), "10.0.0.1") == []
    assert decoder.stats["flows_without_template"] == 1
    decoder.decode(v9(V9_TEMPLATE), "10.0.0.1")
    flows = decoder.decode(v9(V9_DATA), "10.0.0.1")
    assert [(f["src_ip"], f["dst_port"], f["bytes"], f["protocol"]) for f in flows] == [
        ("10.0.5.20", 53, 900, 17)
    ]
    assert decoder.decode(v9(V9_DATA), "10.0.0.2") == []


def test_ipfix_with_variable_length_and_vendor_fields() -> None:
    fields = struct.pack("!HH", 27, 16) + struct.pack("!HH", 28, 16) + struct.pack("!HH", 153, 8)
    fields += struct.pack("!HHI", 0x8000 | 5, 65535, 9999) + struct.pack("!HH", 1, 8)
    template = struct.pack("!HHHH", 2, 8 + len(fields), 300, 5) + fields
    one = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    two = socket.inet_pton(socket.AF_INET6, "2001:db8::2")
    body = one + two + struct.pack("!Q", SECONDS * 1000) + b"\x03abc" + struct.pack("!Q", 77)
    data = struct.pack("!HH", 300, 4 + len(body)) + body
    message = (
        struct.pack("!HHIII", 10, 16 + len(template) + len(data), SECONDS, 0, 1) + template + data
    )
    flow = FlowDecoder().decode(message, "10.0.0.1")[0]
    assert (flow["src_ip"], flow["dst_ip"], flow["bytes"]) == ("2001:db8::1", "2001:db8::2", 77)
    assert flow["end"] == "2026-12-25T12:00:00+00:00"


def test_sflow_packet_samples() -> None:
    tcp = struct.pack("!HHIIBBHHH", 51515, 22, 0, 0, 0x50, 0x02, 0, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, 6, 0, A, B) + tcp
    frame = b"\x01" * 6 + b"\x02" * 6 + struct.pack("!HHH", 0x8100, 5, 0x0800) + ip
    frame += b"\0" * (-len(frame) % 4)
    raw = struct.pack("!IIII", 1, 1500, 4, len(frame)) + frame
    record = struct.pack("!II", 1, len(raw)) + raw
    sample = struct.pack("!IIIIIIII", 1, 3, 512, 0, 0, 3, 4, 1) + record
    datagram = (
        struct.pack("!II4sIIII", 5, 1, A, 0, 1, 1000, 1)
        + struct.pack("!II", 1, len(sample))
        + sample
    )
    flow = FlowDecoder().decode(datagram, "10.0.0.1")[0]
    assert (flow["src_ip"], flow["dst_ip"], flow["dst_port"]) == ("10.0.5.20", "203.0.113.7", 22)
    assert (flow["bytes"], flow["tcp_flags"], flow["input_interface"]) == (1500 * 512, 2, 3)


@pytest.mark.parametrize("data", [b"", b"\x00", b"\x00\x05", v5(3)[:40], b"\x00\x07" + b"\0" * 40,
                                  struct.pack("!II", 5, 9) + b"\xff" * 60])  # fmt: skip
def test_damaged_packets_are_refused(data: bytes) -> None:
    with pytest.raises(FlowError):
        FlowDecoder().decode(data, "10.0.0.1")


def test_random_packets_never_crash_the_decoders() -> None:
    import random

    generator = random.Random(1)
    seeds = [v5(), v9(V9_TEMPLATE, V9_DATA), trap_v2()]
    decoder = FlowDecoder()
    for _ in range(4000):
        data = bytearray(generator.choice(seeds))
        for _ in range(generator.randint(1, 6)):
            data[generator.randrange(len(data))] = generator.randrange(256)
        data = data[: generator.randint(0, len(data))]
        for decode in (lambda d: decoder.decode(d, "x"), snmp.decode):
            with contextlib.suppress(FlowError, snmp.SnmpError):
                decode(bytes(data))


# --- SNMP ---


def tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    return (
        bytes([tag, len(body)]) + body if len(body) < 128 else bytes([tag, 0x81, len(body)]) + body
    )


def oid(text: str) -> bytes:
    numbers = [int(n) for n in text.split(".")]
    out = [numbers[0] * 40 + numbers[1]]
    for number in numbers[2:]:
        chunk = [number & 0x7F]
        while number := number >> 7:
            chunk.append((number & 0x7F) | 0x80)
        out += reversed(chunk)
    return tlv(6, bytes(out))


def trap_v2() -> bytes:
    pairs = tlv(0x30, tlv(0x30, oid("1.3.6.1.2.1.1.3.0"), tlv(0x43, b"\x10")),
                tlv(0x30, oid("1.3.6.1.6.3.1.1.4.1.0"), oid("1.3.6.1.6.3.1.1.5.5")),
                tlv(0x30, oid("1.3.6.1.6.3.18.1.3.0"), tlv(0x40, socket.inet_aton("10.0.9.9"))))  # fmt: skip
    pdu = tlv(0xA7, tlv(2, b"\x01"), tlv(2, b"\0"), tlv(2, b"\0"), pairs)
    return tlv(0x30, tlv(2, b"\x01"), tlv(4, b"secret-community"), pdu)


def test_snmp_traps() -> None:
    record = snmp.decode(trap_v2())
    assert record["trap"] == "authenticationFailure"
    assert "secret-community" not in str(record), "the community is a password"
    row = run([Incoming(record, NOW, "10.0.0.9")])[0]
    assert (row["action"], row["outcome"], row["src_ip"]) == ("logon", "failure", "10.0.9.9")
    pdu = tlv(0xA4, oid("1.3.6.1.4.1.9"), tlv(0x40, socket.inet_aton("10.0.0.3")), tlv(2, b"\x02"),
              tlv(2, b"\0"), tlv(0x43, b"\x01"), tlv(0x30))  # fmt: skip
    old = snmp.decode(tlv(0x30, tlv(2, b"\0"), tlv(4, b"x"), pdu))
    assert (old["trap"], old["agent"]) == ("linkDown", "10.0.0.3")
    with pytest.raises(snmp.SnmpError, match="versions 1 and 2c"):
        snmp.decode(tlv(0x30, tlv(2, b"\x03"), tlv(0x30), tlv(4, b"")))


# --- routing ---


def run(
    items: list[Incoming], *rules: dict[str, Any], pipeline: Pipeline | None = None
) -> list[dict[str, Any]]:
    pipeline = pipeline or Pipeline("test")
    pipeline.router.load([RoutingRule(id=uuid4(), name=f"r{i}", **r) for i, r in enumerate(rules)])
    rows = pipeline.process(items, UUID(int=1)).rows
    return [dict(zip(COLUMNS, row, strict=True)) for row in rows]


def line(text: str) -> Incoming:
    return Incoming(f"<38>1 2026-12-25T11:59:00Z web1 sshd 1 - - {text}", NOW, "10.0.0.5")


FAILED = "Failed password for bob from 203.0.113.7 port 5 ssh2"
OK = "Accepted password for bob from 203.0.113.7 port 5 ssh2"


def test_routing_changes_or_drops_events() -> None:
    rows = run([line(FAILED), line(OK)],
               {"query": "outcome:failure", "action": "retain", "days": 365},
               {"query": "user:bob", "action": "tag", "tag": "watch"},
               {"query": "outcome:success fields.tag:watch", "action": "drop"})  # fmt: skip
    assert len(rows) == 1
    assert (rows[0]["retention_days"], rows[0]["fields"]["tag"]) == (365, "watch")


def test_aggregation_keeps_the_number_of_repeats() -> None:
    pipeline = Pipeline("test")
    rows = run([line(FAILED)] * 5 + [line(OK)], {"query": "action:logon", "action": "aggregate"},
               pipeline=pipeline)  # fmt: skip
    assert len(rows) == 2
    assert rows[0]["fields"]["repeat_count"] == "5"
    assert pipeline.router.stats["aggregated"] == 4


def test_forwarding_sends_the_original_and_survives_a_dead_target() -> None:
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]
    rule = {"query": "action:logon", "action": "forward", "host": "127.0.0.1", "port": port}
    pipeline = Pipeline("test")
    assert len(run([line(FAILED)], rule, pipeline=pipeline)) == 1
    connection, _ = server.accept()
    received = connection.recv(4096).decode()
    size, _, text = received.partition(" ")
    assert int(size) == len(text)
    assert text == line(FAILED).payload
    connection.close()
    server.close()
    for _ in range(5):
        assert len(run([line(FAILED)], rule, pipeline=pipeline)) == 1, "storage goes on"
    assert pipeline.router.stats["forward_failed"] >= 1


@pytest.mark.parametrize("values", [
    {"query": "nofield:1", "action": "drop"}, {"query": "user:a", "action": "tag"},
    {"query": "user:a", "action": "forward"}, {"query": "user:a", "action": "forward", "host": "a b"},
])  # fmt: skip
def test_bad_routing_rules_are_refused(values: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"value|match"):
        RoutingInput(name="x1", **values)


# --- in-memory search ---

EVENT = {"user": "alice", "src_ip": "10.0.5.20", "severity": "high", "dst_port": 443, "bytes_out": 5000,
         "command_line": 'powershell -enc AAA', "raw": "user alice ran powershell.exe -enc AAA",
         "fields": {"tag": "watch"}, "host": "ws-1", "url": "/a*b"}  # fmt: skip


@pytest.mark.parametrize(("query", "expected"), [
    ("user:alice,bob", True), ("-user:alice", False), ("severity>=medium", True), ("severity>high", False),
    ("src_ip:10.0.0.0/8", True), ("src_ip:192.168.0.0/16", False), ("bytes_out>4999 dst_port:443", True),
    ("command_line:*-enc*", True), ("host:*", True), ("target_user:*", False), ("fields.tag:watch", True),
    ("powershell", True), ("power", False), ("power*", True), ('"ran powershell.exe"', True),
    (r'url:"/a\*b"', True), (r'url:"/a\*c"', False), ("dst_port>=444", False), ("user!=alice", False),
    ("( user:bob OR host:ws-1 dst_port:443 )", True), ("( user:bob OR host:ws-1 dst_port:80 )", False),
    ("user:alice NOT ( host:ws-1 dst_port:443 )", False), ("NOT ( host:ws-1 dst_port:80 )", True),
    ("( user:alice ( dst_port:80 OR dst_port:443 ) OR user:bob )", True), ("alice(", False),
])  # fmt: skip
def test_matcher(query: str, expected: bool) -> None:
    assert compile_query(query)(EVENT) is expected


def test_only_the_known_part_of_a_group_is_asked() -> None:
    from app.siem.matcher import compile_terms

    event, names = {"action": "logon"}, ("action",)
    assert compile_terms("( action:logon user:bob OR action:logoff )", names)(event)
    assert not compile_terms("( action:logoff user:bob OR action:dns_query )", names)(event)
    assert compile_terms("( user:bob OR action:logoff )", names)(event), "user is not known here"
    assert compile_terms("NOT ( action:logon user:bob )", names)(event)
    assert not compile_terms("NOT ( action:logon OR action:logoff )", names)(event)
