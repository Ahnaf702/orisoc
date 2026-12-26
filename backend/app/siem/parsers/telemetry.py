"""Records that the collector decodes itself: network flows and SNMP traps."""

from app.siem.flows import FLOW
from app.siem.parsers.base import (
    Envelope,
    Parsed,
    Parser,
    Record,
    base,
    parse_time,
    register,
)
from app.siem.snmp import TRAP

_PROTOCOLS = {1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 51: "ah",
              58: "icmp6", 89: "ospf", 132: "sctp"}  # fmt: skip


@register
class FlowParser(Parser):
    name, title = "flow", "NetFlow, IPFIX and sFlow"
    product = "Network flow"
    sample = (
        '{"flow_type":"netflow_v9","src_ip":"10.0.5.20","dst_ip":"198.51.100.23","src_port":51515,'
        '"dst_port":443,"protocol":6,"bytes":52311,"packets":61,"tcp_flags":27,'
        '"duration_ms":4200,"end":"2026-12-25T10:15:00+00:00"}'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is not None and FLOW in record

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None or not record.get("src_ip"):
            return None
        number = record.get("protocol", 0)
        protocol = _PROTOCOLS.get(number, str(number)) if number else ""
        amount = record.get("bytes", 0)
        event = base(env, self, (
            f"{protocol or 'Traffic'} from {record['src_ip']}:{record.get('src_port', 0)} to "
            f"{record.get('dst_ip', '')}:{record.get('dst_port', 0)}, {amount} bytes"
        ))  # fmt: skip
        event.update(
            category="network", action="connection_allowed", outcome="success",
            timestamp=parse_time(record.get("end")) or env.timestamp,
            event_code=record[FLOW], host=env.sender, src_ip=record["src_ip"],
            dst_ip=record.get("dst_ip"), src_port=record.get("src_port"),
            dst_port=record.get("dst_port"), protocol=protocol, bytes_out=amount,
            fields={k: record.get(k) for k in (
                "packets", "tcp_flags", "duration_ms", "sampling", "src_mac", "input_interface",
                "output_interface", "application")},
        )  # fmt: skip
        return event


@register
class SnmpPollParser(Parser):
    name, title = "snmp_poll", "SNMP values of a device"
    product = "SNMP"
    sample = (
        '{"snmp_poll":"changed","agent":"10.0.9.9","timestamp":"2026-12-25T10:15:00Z",'
        '"values":{"name":"sw-core-1","uptime":"8640000"},'
        '"changed":{"interface_status.7":["1","2"]}}'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is not None and "snmp_poll" in record

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None or "snmp_poll" not in record:
            return None
        state, agent = str(record["snmp_poll"]), str(record.get("agent") or env.sender)
        values, changed = dict(record.get("values") or {}), dict(record.get("changed") or {})
        name = str(values.get("name") or agent)
        text = {
            "failed": f"{agent} does not answer over SNMP: {record.get('error', '')}",
            "changed": f"{len(changed)} watched values of {name} changed: "
            + ", ".join(f"{k} from {v[0]} to {v[1]}" for k, v in list(changed.items())[:5]),
        }.get(state, f"SNMP values of {name}")
        event = base(env, self, text)
        # 2 is "down" in ifOperStatus, the column that is watched by default.
        down = any(k.startswith("interface_status.") and v[1] == "2" for k, v in changed.items())
        event.update(
            category="configuration" if state == "changed" else "system",
            action="config_changed" if state == "changed" else "other",
            outcome="failure" if state == "failed" else "success",
            severity="low" if state == "failed" or down else "informational",
            event_code=f"snmp_{state}", host=name,
            timestamp=parse_time(record.get("timestamp")) or env.timestamp,
            fields={**values, **{k: f"{v[0]} > {v[1]}" for k, v in changed.items()}},
        )  # fmt: skip
        return event


@register
class SnmpTrapParser(Parser):
    name, title = "snmp_trap", "SNMP traps"
    product = "SNMP"
    sample = (
        '{"snmp_version":"2c","trap_oid":"1.3.6.1.6.3.1.1.5.5","trap":"authenticationFailure",'
        '"variables":{"1.3.6.1.6.3.18.1.3.0":"10.0.9.9"}}'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is not None and TRAP in record

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None or "trap" not in record:
            return None
        trap = str(record["trap"])
        variables = dict(record.get("variables") or {})
        event = base(env, self, f"SNMP trap {trap}")
        failed = trap == "authenticationFailure"
        event.update(
            category="authentication" if failed else "system",
            action="logon" if failed else "other", outcome="failure" if failed else "unknown",
            severity="low" if failed or trap == "linkDown" else "informational",
            event_code=trap, host=record.get("agent") or env.sender,
            src_ip=variables.get("1.3.6.1.6.3.18.1.3.0") if failed else None,
            fields={"trap_oid": record.get("trap_oid"), **variables},
        )  # fmt: skip
        return event
