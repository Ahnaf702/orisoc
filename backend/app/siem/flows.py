"""NetFlow v5 and v9, IPFIX and sFlow v5: from UDP packets to one record per flow.

Version 9 and IPFIX describe their records in templates, which the exporter sends every few
minutes. Flows that arrive before their template cannot be read, and are counted.
"""

import ipaddress
import struct
from collections import Counter
from datetime import UTC, datetime
from typing import Any

FLOW = "flow_type"  # the key by which the parser knows these records
MAX_TEMPLATES = 5000

# Information elements that both v9 and IPFIX use.
_FIELDS = {
    1: "bytes", 2: "packets", 4: "protocol", 6: "tcp_flags", 7: "src_port", 8: "src_ip",
    10: "input_interface", 11: "dst_port", 12: "dst_ip", 14: "output_interface", 21: "last_up",
    22: "first_up", 27: "src_ip", 28: "dst_ip", 34: "sampling", 50: "sampling", 56: "src_mac",
    61: "flow_direction", 85: "bytes", 86: "packets", 95: "application", 150: "start_s",
    151: "end_s", 152: "start_ms", 153: "end_ms", 305: "sampling",
}  # fmt: skip
_ADDRESSES = {8, 12, 27, 28}


class FlowError(ValueError):
    """The packet is damaged, or of a version that is not supported."""


class FlowDecoder:
    """Remembers templates per exporter."""

    def __init__(self) -> None:
        self.templates: dict[tuple[str, int, int, int], list[tuple[int, int, int]]] = {}
        self.stats: Counter[str] = Counter()

    def decode(self, data: bytes, sender: str) -> list[dict[str, Any]]:
        try:
            version = struct.unpack_from("!H", data)[0]
            if version == 5:
                return self._v5(data)
            if version == 9:
                return self._v9(data, sender)
            if version == 10:
                return self._ipfix(data, sender)
            if struct.unpack_from("!I", data)[0] == 5:
                return self._sflow(data)
        except (struct.error, IndexError, ipaddress.AddressValueError) as exc:
            raise FlowError("the packet is shorter than it says") from exc
        raise FlowError(f"version {version} is not supported")

    # --- NetFlow v5: fixed records ---

    @staticmethod
    def _v5(data: bytes) -> list[dict[str, Any]]:
        _, count, uptime, seconds, nanoseconds, _, _, _, sampling = struct.unpack_from(
            "!HHIIIIBBH", data
        )
        now = seconds + nanoseconds / 1e9
        rate = max(1, sampling & 0x3FFF)
        flows = []
        for index in range(min(count, 30)):
            r = struct.unpack_from("!4s4s4sHHIIIIHHBBBBHHBBH", data, 24 + index * 48)
            flows.append(_record("netflow_v5", {
                "src_ip": _ip(r[0]), "dst_ip": _ip(r[1]), "input_interface": r[3],
                "output_interface": r[4], "packets": r[5] * rate, "bytes": r[6] * rate,
                "start_ms": (now - (uptime - r[7]) / 1000) * 1000,
                "end_ms": (now - (uptime - r[8]) / 1000) * 1000,
                "src_port": r[9], "dst_port": r[10], "tcp_flags": r[12], "protocol": r[13],
            }))  # fmt: skip
        return flows

    # --- NetFlow v9 and IPFIX: templates ---

    def _v9(self, data: bytes, sender: str) -> list[dict[str, Any]]:
        _, _, uptime, seconds, _, domain = struct.unpack_from("!HHIIII", data)
        boot = seconds * 1000 - uptime
        return self._sets(data, 20, len(data), ("netflow_v9", sender, domain), 0, 1, boot)

    def _ipfix(self, data: bytes, sender: str) -> list[dict[str, Any]]:
        _, length, _, _, domain = struct.unpack_from("!HHIII", data)
        end = min(length, len(data))
        return self._sets(data, 16, end, ("ipfix", sender, domain), 2, 3, 0)

    def _sets(
        self, data: bytes, position: int, end: int, exporter: tuple[str, str, int],
        template_set: int, options_set: int, boot: float,
    ) -> list[dict[str, Any]]:  # fmt: skip
        kind, sender, domain = exporter
        flows: list[dict[str, Any]] = []
        while position + 4 <= end:
            set_id, length = struct.unpack_from("!HH", data, position)
            if length < 4:
                break
            body = data[position + 4 : min(position + length, end)]
            if set_id == template_set:
                self._learn(body, sender, domain, 10 if kind == "ipfix" else 9)
            elif set_id >= 256:
                template = self.templates.get(
                    (sender, domain, set_id, 10 if kind == "ipfix" else 9)
                )
                if template is None:
                    self.stats["flows_without_template"] += 1
                else:
                    flows += [_record(kind, r, boot) for r in self._records(body, template)]
            elif set_id == options_set:
                self.stats["option_templates"] += 1  # describe the exporter, not traffic
            position += length
        return flows

    def _learn(self, body: bytes, sender: str, domain: int, version: int) -> None:
        position = 0
        while position + 4 <= len(body):
            template_id, count = struct.unpack_from("!HH", body, position)
            position += 4
            if template_id < 256 or count == 0 or position + count * 4 > len(body):
                return  # padding, or a withdrawal
            fields = []
            for _ in range(count):
                element, length = struct.unpack_from("!HH", body, position)
                position += 4
                enterprise = 0
                if version == 10 and element & 0x8000:
                    element &= 0x7FFF
                    enterprise = struct.unpack_from("!I", body, position)[0]
                    position += 4
                fields.append((element, length, enterprise))
            if len(self.templates) >= MAX_TEMPLATES:
                self.templates.clear()
            self.templates[(sender, domain, template_id, version)] = fields

    @staticmethod
    def _records(body: bytes, template: list[tuple[int, int, int]]) -> list[dict[str, Any]]:
        fixed = sum(length for _, length, _ in template if length != 65535)
        if fixed == 0:
            return []
        records, position = [], 0
        while position + fixed <= len(body):
            values: dict[str, Any] = {}
            for element, length, enterprise in template:
                if length == 65535:  # variable length
                    length = body[position]
                    position += 1
                    if length == 255:
                        length = struct.unpack_from("!H", body, position)[0]
                        position += 2
                raw = body[position : position + length]
                position += length
                name = _FIELDS.get(element) if not enterprise else None
                if name and any(raw):
                    values[name] = (
                        _ip(raw) if element in _ADDRESSES
                        else raw.hex(":") if name == "src_mac"
                        else raw.hex() if name == "application"
                        else int.from_bytes(raw)
                    )  # fmt: skip
            records.append(values)
        return records

    # --- sFlow v5: samples of packets ---

    def _sflow(self, data: bytes) -> list[dict[str, Any]]:
        address_type = struct.unpack_from("!I", data, 4)[0]
        position = 8 + (4 if address_type == 1 else 16) + 12
        count = struct.unpack_from("!I", data, position)[0]
        position += 4
        flows = []
        for _ in range(min(count, 200)):
            kind, length = struct.unpack_from("!II", data, position)
            sample = data[position + 8 : position + 8 + length]
            position += 8 + length
            if kind == 1:
                rate, start = struct.unpack_from("!I", sample, 8)[0], 28
                interfaces = struct.unpack_from("!II", sample, 20)
            elif kind == 3:  # the same with longer interface numbers
                rate, start = struct.unpack_from("!I", sample, 12)[0], 40
                interfaces = struct.unpack_from("!4xI4xI", sample, 24)
            else:
                continue  # counters
            records = struct.unpack_from("!I", sample, start)[0]
            start += 4
            for _ in range(min(records, 20)):
                record_kind, record_length = struct.unpack_from("!II", sample, start)
                body = sample[start + 8 : start + 8 + record_length]
                start += 8 + record_length
                if record_kind != 1:
                    continue
                protocol, frame, _, header = struct.unpack_from("!IIII", body)
                packet = _ethernet(body[16 : 16 + header]) if protocol == 1 else None
                if packet:
                    packet |= {"bytes": frame * rate, "packets": rate, "sampling": rate,
                               "input_interface": interfaces[0],
                               "output_interface": interfaces[1]}  # fmt: skip
                    flows.append(_record("sflow_v5", packet))
        return flows


def _ethernet(frame: bytes) -> dict[str, Any] | None:
    kind, start = struct.unpack_from("!H", frame, 12)[0], 14
    while kind in (0x8100, 0x88A8):  # VLAN tags
        kind = struct.unpack_from("!H", frame, start + 2)[0]
        start += 4
    values: dict[str, Any] = {"src_mac": frame[6:12].hex(":")}
    if kind == 0x0800:
        header = (frame[start] & 0x0F) * 4
        values |= {"protocol": frame[start + 9], "src_ip": _ip(frame[start + 12 : start + 16]),
                   "dst_ip": _ip(frame[start + 16 : start + 20])}  # fmt: skip
    elif kind == 0x86DD:
        header = 40
        values |= {"protocol": frame[start + 6], "src_ip": _ip(frame[start + 8 : start + 24]),
                   "dst_ip": _ip(frame[start + 24 : start + 40])}  # fmt: skip
    else:
        return None
    start += header
    if values["protocol"] in (6, 17) and len(frame) >= start + 4:
        values["src_port"], values["dst_port"] = struct.unpack_from("!HH", frame, start)
        if values["protocol"] == 6 and len(frame) > start + 13:
            values["tcp_flags"] = frame[start + 13]
    return values


def _ip(raw: bytes) -> str:
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw))
    return str(ipaddress.IPv6Address(raw)) if len(raw) == 16 else ""


def _record(kind: str, values: dict[str, Any], boot: float = 0) -> dict[str, Any]:
    start = values.pop("start_ms", None) or values.pop("start_s", 0) * 1000
    end = values.pop("end_ms", None) or values.pop("end_s", 0) * 1000
    first, last = values.pop("first_up", None), values.pop("last_up", None)
    if boot and last is not None:
        start, end = boot + (first or last), boot + last
    record = {FLOW: kind, **values}
    if end:
        record["end"] = datetime.fromtimestamp(end / 1000, UTC).isoformat()
        record["duration_ms"] = max(0, round(end - (start or end)))
    return record
