"""SNMP traps and informs, versions 1 and 2c. Version 3 needs keys, see app/siem/snmp_v3.py.

Only the part of BER that traps use is read here, so no library with C code has to parse packets
from strangers.
"""

from typing import Any

TRAP = "snmp_version"
MAX_VARIABLES = 60
_TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
_GENERIC = ("coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure",
            "egpNeighborLoss")  # fmt: skip
_NAMES = {f"1.3.6.1.6.3.1.1.5.{i}": name for i, name in enumerate(_GENERIC, start=1)}


class SnmpError(ValueError):
    pass


def _tlv(data: bytes, position: int) -> tuple[int, bytes, int]:
    try:
        tag, length = data[position], data[position + 1]
        position += 2
        if length & 0x80:
            size = length & 0x7F
            if not 0 < size <= 4:
                raise SnmpError("unsupported length")
            length = int.from_bytes(data[position : position + size])
            position += size
    except IndexError as exc:
        raise SnmpError("the packet ends early") from exc
    end = position + length
    if end > len(data):
        raise SnmpError("the packet ends early")
    return tag, data[position:end], end


def _items(data: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    position = 0
    while position < len(data) and len(items) < MAX_VARIABLES:
        tag, value, position = _tlv(data, position)
        items.append((tag, value))
    return items


def _oid(data: bytes) -> str:
    if not data:
        return ""
    numbers, value = [min(data[0] // 40, 2)], 0
    numbers.append(data[0] - numbers[0] * 40)
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            numbers.append(value)
            value = 0
    return ".".join(map(str, numbers))


def _value(tag: int, data: bytes) -> str:
    if tag == 0x02:
        return str(int.from_bytes(data, signed=True))
    if tag in (0x41, 0x42, 0x43, 0x46):  # counters and time
        return str(int.from_bytes(data))
    if tag == 0x06:
        return _oid(data)
    if tag == 0x40 and len(data) == 4:
        return ".".join(map(str, data))
    if tag == 0x04:
        text = data.decode("utf-8", errors="replace")
        return text if text.isprintable() else data.hex(":")
    return ""


def decode(data: bytes) -> dict[str, Any]:
    tag, body, _ = _tlv(data, 0)
    parts = _items(body)
    if tag != 0x30 or len(parts) < 3:
        raise SnmpError("this is not an SNMP message")
    version = int.from_bytes(parts[0][1])
    if version not in (0, 1):
        raise SnmpError("only versions 1 and 2c arrive here, version 3 needs its own input")
    kind, pdu = parts[2]
    # The community is a password, so it is left out.
    return read_pdu(kind, pdu, "1" if version == 0 else "2c")


def read_pdu(kind: int, pdu: bytes, version: str) -> dict[str, Any]:
    record: dict[str, Any] = {TRAP: version}
    if kind == 0xA4:  # version 1
        fields = _items(pdu)
        if len(fields) < 6:
            raise SnmpError("the trap is incomplete")
        generic = int.from_bytes(fields[2][1])
        enterprise = _oid(fields[0][1])
        record["agent"] = _value(0x40, fields[1][1])
        record["trap_oid"] = (
            f"1.3.6.1.6.3.1.1.5.{generic + 1}" if generic < len(_GENERIC)
            else f"{enterprise}.0.{int.from_bytes(fields[3][1])}"
        )  # fmt: skip
        variables = _items(fields[5][1])
    elif kind in (0xA6, 0xA7):  # inform and trap of version 2c
        fields = _items(pdu)
        if len(fields) < 4:
            raise SnmpError("the trap is incomplete")
        variables = _items(fields[3][1])
    else:
        raise SnmpError("only traps and informs are accepted")
    values = {}
    for _, pair in variables:
        name_and_value = _items(pair)
        if len(name_and_value) == 2:
            values[_oid(name_and_value[0][1])] = _value(*name_and_value[1])
    if oid := values.pop(_TRAP_OID, ""):
        record["trap_oid"] = oid
    record["trap"] = _NAMES.get(record.get("trap_oid", ""), record.get("trap_oid", ""))
    record["variables"] = values
    return record
