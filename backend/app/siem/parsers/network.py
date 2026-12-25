"""Firewalls and network devices: FortiGate, Palo Alto PAN-OS, Cisco ASA and IOS."""

import csv
import re
from datetime import datetime
from typing import Any

from app.siem import patterns
from app.siem.parsers.base import (
    Envelope,
    Parsed,
    Parser,
    Record,
    base,
    key_values,
    parse_time,
    register,
)  # fmt: skip

_ALLOWED = {"accept", "allow", "allowed", "pass", "passthrough", "permitted", "close", "timeout",
            "client-rst", "server-rst", "ip-conn", "start", "alert"}  # fmt: skip


def _verdict(allowed: bool) -> dict[str, str]:
    return {
        "action": "connection_allowed" if allowed else "connection_denied",
        "outcome": "success" if allowed else "failure",
    }


@register
class FortiGateParser(Parser):
    name, title = "fortigate", "Fortinet FortiGate"
    vendor, product = "Fortinet", "FortiGate"
    sample = (
        '<189>date=2026-12-25 time=10:15:00 devname="FGT-HQ" devid="FG100F0000000001" '
        'eventtime=1798193700000000000 tz="+0000" logid="0000000013" type="traffic" '
        'subtype="forward" level="notice" vd="root" srcip=10.0.5.20 srcport=51515 '
        'dstip=198.51.100.23 dstport=443 proto=6 action="accept" policyid=12 '
        'policyname="LAN-to-Internet" service="HTTPS" dstcountry="Netherlands" '
        "sentbyte=52311 rcvdbyte=91022"
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is None and "devid=" in message and "logid=" in message

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        f = key_values(message)
        if "type" not in f:
            return None
        event = base(env, self, f.get("msg") or f.get("logdesc") or message)
        stamp = parse_time(f.get("eventtime"))
        if stamp is None and "date" in f:
            zone = f.get("tz", "")
            offset = f"{zone[:3]}:{zone[3:]}" if re.fullmatch(r"[+-]\d{4}", zone) else ""
            stamp = parse_time(f"{f['date']}T{f.get('time', '00:00:00')}{offset}", env.zone)
        level = {"emergency": "critical", "alert": "high", "critical": "high", "error": "medium",
                 "warning": "low"}.get(f.get("level", ""), "informational")  # fmt: skip
        event.update(
            timestamp=stamp or env.timestamp, host=f.get("devname") or f.get("devid"),
            process="", severity=level, event_code=f.get("logid"),
            src_ip=f.get("srcip"), src_port=f.get("srcport"), src_country=f.get("srccountry"),
            dst_ip=f.get("dstip"), dst_port=f.get("dstport"), dst_country=f.get("dstcountry"),
            protocol={"6": "tcp", "17": "udp", "1": "icmp"}.get(f.get("proto", ""), f.get("proto")),
            user=f.get("user") or f.get("unauthuser"), rule_name=f.get("policyname"),
            bytes_out=f.get("sentbyte"), bytes_in=f.get("rcvdbyte"), domain=f.get("hostname"),
            url=f.get("url"), fields={
                k: f[k] for k in ("type", "subtype", "policyid", "service", "app", "vd", "srcintf",
                                  "dstintf", "action", "sessionid", "srcname") if k in f
            },
        )  # fmt: skip
        action = f.get("action", "").lower()
        if f["type"] == "traffic":
            event.update(category="network", message=f"{action or 'traffic'} "
                         f"{f.get('srcip')} to {f.get('dstip')}:{f.get('dstport')}",
                         **_verdict(action in _ALLOWED))  # fmt: skip
        elif f["type"] == "utm":
            self._utm(f, action, event)
        else:
            self._system(f, action, event)
        return event

    @staticmethod
    def _utm(f: dict[str, str], action: str, event: Parsed) -> None:
        subtype = f.get("subtype", "")
        blocked = action not in _ALLOWED and action not in ("detected", "monitored", "log-only")
        event["outcome"] = "failure" if blocked else "success"
        if subtype in ("virus", "ips", "anomaly", "waf"):
            event.update(
                category="threat", action="threat_detected",
                rule_name=f.get("attack") or f.get("virus") or f.get("dtype"),
                severity=f.get("severity") or ("high" if subtype == "virus" else event["severity"]),
                file_path=f.get("filename"), file_hash=f.get("analyticscksum"),
            )  # fmt: skip
        elif subtype == "dns":
            event.update(category="dns", action="dns_query", domain=f.get("qname"))
        else:
            event.update(category="web", action="web_request" if not blocked
                         else "connection_denied", rule_name=f.get("catdesc"))  # fmt: skip

    @staticmethod
    def _system(f: dict[str, str], action: str, event: Parsed) -> None:
        text = f"{action} {f.get('logdesc', '')} {f.get('msg', '')}".lower()
        event["src_ip"] = f.get("srcip") or f.get("remip")
        failed = "fail" in text or f.get("status", "").lower() in ("failed", "failure")
        if (
            "tunnel-up" in action
            or "login" in text
            or (f.get("subtype") == "user" and "auth" in text)
        ):
            event.update(category="authentication", action="logon",
                         outcome="failure" if failed else "success",
                         severity="low" if failed else "informational")  # fmt: skip
        elif "tunnel-down" in action or "logout" in text:
            event.update(category="authentication", action="logoff", outcome="success")
        elif "cfgpath" in f or "config" in text:
            event.update(category="configuration", action="config_changed", outcome="success",
                         severity="low")  # fmt: skip


@register
class PaloAltoParser(Parser):
    name, title = "paloalto", "Palo Alto Networks PAN-OS"
    vendor, product = "Palo Alto Networks", "PAN-OS"
    sample = (
        "<14>Dec 25 10:15:00 PA-3220 1,2026/12/25 10:15:00,001801000001,THREAT,vulnerability,2562,"
        "2026/12/25 10:15:00,203.0.113.45,10.0.1.10,203.0.113.45,10.0.1.10,Internet-to-DMZ,,,"
        "web-browsing,vsys1,untrust,dmz,ethernet1/1,ethernet1/2,Forward,2026/12/25 10:15:00,33821,1,"
        '44321,80,0,0,0x2000,tcp,reset-both,"login.php",HTTP SQL Injection Attempt(30514),any,'
        "high,client-to-server,7101,0x0,Netherlands,10.0.0.0-10.255.255.255"
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is None and bool(
            patterns.match(r"^\d*,\d{4}/\d\d/\d\d \d\d:\d\d:\d\d,\w+,(TRAFFIC|THREAT|SYSTEM|CONFIG|"
                     r"GLOBALPROTECT|USERID|URL),", message)
        )  # fmt: skip

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        try:
            row = next(csv.reader([message]))
        except (csv.Error, StopIteration):
            return None
        if len(row) < 8:
            return None

        def at(index: int) -> str:
            return row[index] if index < len(row) else ""

        kind = row[3]
        event = base(env, self, "")
        event.update(process="", event_code=f"{kind}/{at(4)}", timestamp=self._time(at(6), env)
                     or self._time(at(1), env) or env.timestamp)  # fmt: skip
        if kind in ("TRAFFIC", "THREAT"):
            event.update(
                category="network", src_ip=at(7), dst_ip=at(8), rule_name=at(11), user=at(12),
                src_port=at(24), dst_port=at(25), protocol=at(29),
                fields={"application": at(14), "zone_from": at(16), "zone_to": at(17),
                        "device_action": at(30), "session": at(22)},
                **_verdict(at(30).lower() in _ALLOWED),
            )  # fmt: skip
        if kind == "TRAFFIC":
            event.update(bytes_out=at(32), bytes_in=at(33), src_country=at(41), dst_country=at(42),
                         message=f"{at(30)} {at(7)} to {at(8)}:{at(25)} ({at(14)})")  # fmt: skip
        elif kind == "THREAT":
            event.update(
                category="web" if at(4) == "url" else "threat",
                action="web_request" if at(4) == "url" else "threat_detected",
                url=at(31) if at(4) == "url" else "", severity=at(34), src_country=at(38),
                dst_country=at(39), message=f"{at(32)} from {at(7)} to {at(8)}",
            )  # fmt: skip
            event["fields"].update(threat_id=at(32), target=at(31), threat_category=at(33))
            if event["category"] == "threat":
                event["fields"]["policy"] = at(11)
                event["rule_name"] = patterns.sub(r"\(\d+\)$", "", at(32))
        elif kind == "SYSTEM":
            text = at(14)
            failed = "fail" in text.lower()
            event.update(message=text, severity=at(13), event_code=at(8) or event["event_code"])
            if at(4) in ("auth", "globalprotect") or "auth" in at(8):
                user = patterns.search(r"user '([^']+)'", text)
                ip = patterns.search(r"From: ([0-9a-fA-F.:]+)", text)
                event.update(category="authentication", action="logon",
                             outcome="failure" if failed else "success",
                             user=user[1] if user else "", src_ip=ip[1].rstrip(".") if ip else "")  # fmt: skip
        elif kind == "CONFIG":
            event.update(category="configuration", action="config_changed", severity="low",
                         src_ip=at(7), user=at(10), message=f"{at(9)} {at(13)}: {at(12)}",
                         outcome="success" if "succe" in at(12).lower() else "failure")  # fmt: skip
        return event

    @staticmethod
    def _time(value: str, env: Envelope) -> datetime | None:
        return parse_time(value.replace("/", "-"), env.zone) if value else None


_ENDPOINT = r"(?:[\w.\-]+:)?([0-9a-fA-F.:]+)/(\d+|[\w-]+)"


@register
class CiscoParser(Parser):
    name, title = "cisco", "Cisco ASA, Firepower and IOS"
    vendor, product = "Cisco", "IOS"
    sample = (
        "<164>Dec 25 2026 10:15:00 asa-edge : %ASA-4-106023: Deny tcp src "
        'outside:203.0.113.45/51234 dst inside:10.0.1.10/22 by access-group "outside_in" [0x0, 0x0]'
    )
    _CODE = patterns.compile(
        r"(?s)%(ASA|FTD|PIX|[A-Z0-9_]+(?:-[A-Z0-9_]+)*?)-(\d)-([A-Z0-9_]+): ?(.*)"
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is None and bool(self._CODE.search(message[:200]))

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        match = self._CODE.search(message)
        if not match:
            return None
        facility, level, code, text = match.groups()
        event = base(env, self, text)
        event.update(
            process="", severity=("critical", "critical", "high", "medium", "low")[int(level)]
            if int(level) < 5 else "informational",
        )  # fmt: skip
        if facility in ("ASA", "FTD", "PIX"):
            event.update(product=facility, event_code=code)
            self._asa(code, text, event)
        else:
            event["event_code"] = f"{facility}-{code}"
            self._ios(facility, code, text, event)
        return event

    @staticmethod
    def _flow(match: re.Match[str], first: int = 1) -> dict[str, str]:
        return {
            "src_ip": match[first], "src_port": match[first + 1],
            "dst_ip": match[first + 2], "dst_port": match[first + 3],
        }  # fmt: skip

    def _asa(self, code: str, text: str, event: Parsed) -> None:
        if code in ("106023", "106100") and (
            m := patterns.search(
                rf"(\w+) src {_ENDPOINT} dst {_ENDPOINT}(?:.*?access-group \"([^\"]+)\")?", text
            )
        ):
            event.update(category="network", protocol=m[1], rule_name=m[6], **self._flow(m, 2),
                         **_verdict("permitted" in text.lower()), severity="low")  # fmt: skip
        elif code in ("106001", "106006", "106007", "106015") and (
            m := patterns.search(rf"(?:from) {_ENDPOINT} to {_ENDPOINT}", text)
        ):
            event.update(category="network", **self._flow(m), **_verdict(False), severity="low",
                         protocol="udp" if code != "106001" and "UDP" in text else "tcp")  # fmt: skip
        elif code in ("302013", "302015") and (
            m := patterns.search(
                rf"Built (inbound|outbound) (\w+) connection \d+ for {_ENDPOINT} \S+ to {_ENDPOINT}",
                text,
            )
        ):
            flow = self._flow(m, 3)
            if m[1] == "outbound":  # the "for" side is the far end
                flow = {"src_ip": m[5], "src_port": m[6], "dst_ip": m[3], "dst_port": m[4]}
            event.update(category="network", protocol=m[2], **flow, **_verdict(True))
        elif code in ("302014", "302016") and (
            m := patterns.search(
                rf"Teardown (\w+) connection \d+ for {_ENDPOINT} to {_ENDPOINT} duration \S+ bytes (\d+)",
                text,
            )
        ):
            flow = self._flow(m, 2)
            if int(m[3]) < 1024 <= int(m[5]):  # the record does not say who connected to whom
                flow = {"src_ip": m[4], "src_port": m[5], "dst_ip": m[2], "dst_port": m[3]}
            event.update(category="network", action="connection_closed", outcome="success",
                         protocol=m[1], **flow, fields={"bytes_total": m[6]})  # fmt: skip
        elif code in ("605004", "605005") and (
            m := patterns.search(rf"from {_ENDPOINT} to \S+ for user \"([^\"]*)\"", text)
        ):
            event.update(self._login(code == "605005", m[3], m[1]))
        elif code in ("113005", "113015", "113004", "113012"):
            user = patterns.search(r"user = (\S+)", text)
            address = patterns.search(r"user IP = (\S+)", text)
            event.update(self._login(code in ("113004", "113012"), user[1] if user else "",
                                     address[1] if address else ""))  # fmt: skip
        elif code == "722051" and (m := patterns.search(r"User <([^>]*)> IP <([^>]*)>", text)):
            event.update(self._login(True, m[1], m[2]))
        elif code == "113019" and (m := patterns.search(r"Username = ([^,]+), IP = ([^,]+)", text)):
            event.update(category="authentication", action="logoff", outcome="success", user=m[1],
                         src_ip=m[2])  # fmt: skip
        elif code in ("111008", "111010") and (m := patterns.search(r"[Uu]ser '([^']+)'", text)):
            event.update(category="configuration", action="config_changed", outcome="success",
                         user=m[1])  # fmt: skip
        elif code.startswith("4000") and len(code) == 6:
            m = patterns.search(r"IDS:\d+ (.*?) from (\S+) to (\S+)", text)
            event.update(category="threat", action="threat_detected",
                         rule_name=m[1] if m else "", src_ip=m[2] if m else "",
                         dst_ip=m[3] if m else "")  # fmt: skip

    @staticmethod
    def _login(ok: bool, user: str, address: str) -> dict[str, Any]:
        return {
            "category": "authentication", "action": "logon", "user": user, "src_ip": address,
            "outcome": "success" if ok else "failure",
            "severity": "informational" if ok else "low",
        }  # fmt: skip

    def _ios(self, facility: str, code: str, text: str, event: Parsed) -> None:
        if facility == "SEC_LOGIN" or code in ("LOGIN_FAILED", "LOGIN_SUCCESS"):
            user = patterns.search(r"\[user: ([^\]]*)\]", text)
            source = patterns.search(r"\[Source: ([^\]]*)\]", text)
            event.update(self._login("SUCCESS" in code, user[1] if user else "",
                                     source[1] if source else ""))  # fmt: skip
        elif code == "CONFIG_I":
            m = patterns.search(r"by (\S+)(?: on \S+)?(?: \(([\d.]+)\))?", text)
            event.update(category="configuration", action="config_changed", outcome="success",
                         user=m[1] if m else "", src_ip=m[2] if m and m[2] else "")  # fmt: skip
        elif code.startswith("IPACCESSLOG") and (
            m := patterns.search(
                r"list (\S+) (denied|permitted) (\w+) ([\d.]+)(?:\((\d+)\))?.*?-> ([\d.]+)(?:\((\d+)\))?",
                text,
            )
        ):
            event.update(category="network", rule_name=m[1], protocol=m[3], src_ip=m[4],
                         src_port=m[5], dst_ip=m[6], dst_port=m[7],
                         **_verdict(m[2] == "permitted"))  # fmt: skip
