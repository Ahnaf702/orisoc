"""Windows event log and Sysmon, as JSON from Fluent Bit, NXLog, Winlogbeat or Vector, or as XML."""

from collections.abc import Callable, Mapping
from typing import Any

from app.siem.parsers.base import (
    Envelope,
    Parsed,
    Parser,
    Record,
    parse_time,
    pick,
    register,
)  # fmt: skip

# Fluent Bit sends the values of an event without their names, in the order of the event's
# manifest. These are the names, for the events that this parser understands.
_ACCOUNT = ["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName",
            "SubjectDomainName", "SubjectLogonId"]  # fmt: skip
_GROUP = ["MemberName", "MemberSid", *_ACCOUNT]
_STRINGS: dict[int, list[str]] = {
    4624: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
           "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType",
           "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "LogonGuid",
           "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId", "ProcessName",
           "IpAddress", "IpPort"],
    4625: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
           "TargetUserSid", "TargetUserName", "TargetDomainName", "Status", "FailureReason",
           "SubStatus", "LogonType", "LogonProcessName", "AuthenticationPackageName",
           "WorkstationName", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId",
           "ProcessName", "IpAddress", "IpPort"],
    4672: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
           "PrivilegeList"],
    4688: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
           "NewProcessId", "NewProcessName", "TokenElevationType", "ProcessId", "CommandLine",
           "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId",
           "ParentProcessName"],
    4720: _ACCOUNT, 4722: _ACCOUNT, 4723: _ACCOUNT, 4724: _ACCOUNT, 4725: _ACCOUNT, 4726: _ACCOUNT,
    4728: _GROUP, 4732: _GROUP, 4756: _GROUP, 4729: _GROUP, 4733: _GROUP, 4757: _GROUP,
    4740: ["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName"],
    7045: ["ServiceName", "ImagePath", "ServiceType", "StartType", "AccountName"],
}  # fmt: skip

LOGON_TYPES = {
    "2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock",
    "8": "network cleartext", "9": "new credentials", "10": "remote interactive",
    "11": "cached interactive",
}  # fmt: skip
_PRIVILEGED = ("admin", "operators", "schema", "enterprise", "-512", "-519", "-544")


def _data(record: Record) -> dict[str, Any]:
    """The named event values, wherever the agent put them."""
    for path in (
        "winlog.event_data",
        "EventData",
        "event_data",
        "Event.EventData",
        "string_inserts_map",
    ):
        found = pick(record, path)
        if isinstance(found, Mapping):
            inner = found.get("Data")
            return dict(inner) if isinstance(inner, Mapping) else dict(found)
    strings = pick(record, "StringInserts")
    names = _STRINGS.get(_event_id(record), [])
    if isinstance(strings, list):
        return dict(zip(names, strings, strict=False))
    return dict(record)  # NXLog puts the values at the top level


def _event_id(record: Record) -> int:
    value = pick(
        record, "EventID", "winlog.event_id", "event_id", "EventId", "Event.System.EventID"
    )
    if isinstance(value, Mapping):
        value = value.get("Value") or value.get("#text")
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _provider(record: Record) -> str:
    return str(
        pick(
            record,
            "ProviderName",
            "winlog.provider_name",
            "SourceName",
            "Provider",
            "provider_name",
        )
        or ""
    )


@register
class WindowsParser(Parser):
    name, title = "windows", "Windows event log and Sysmon (JSON or XML)"
    vendor, product = "Microsoft", "Windows"
    version = 2  # also reads XML
    sample = (
        '{"EventID": 4625, "ProviderName": "Microsoft-Windows-Security-Auditing", '
        '"Channel": "Security", "Computer": "DC01.corp.example", '
        '"TimeCreated": "2026-12-25 10:15:01 +0000", "EventData": {"TargetUserName": "alice", '
        '"TargetDomainName": "CORP", "LogonType": "3", "IpAddress": "10.0.5.20", '
        '"SubStatus": "0xC000006A"}}'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return (
            record is not None
            and _event_id(record) > 0
            and bool(_provider(record) or pick(record, "Channel", "winlog.channel"))
        )

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None:
            return None
        code, data = _event_id(record), _data(record)
        channel = str(pick(record, "Channel", "winlog.channel") or "")
        text = str(pick(record, "Message", "message") or "")
        event: Parsed = {
            "source_type": self.name, "vendor": self.vendor, "product": self.product,
            "event_code": str(code), "category": "system", "action": "other",
            "host": pick(record, "Computer", "winlog.computer_name", "Hostname", "host.name"),
            "message": text.split("\n", 1)[0].strip()
            or f"{_provider(record) or channel or 'Windows'} event {code}",
            "timestamp": parse_time(
                pick(record, "@timestamp", "TimeCreated", "EventTime", "UtcTime", "date"), env.zone
            ) or env.timestamp,
            "severity": {"1": "critical", "2": "medium", "3": "low"}.get(
                str(pick(record, "Level", "LevelValue") or ""), "informational"
            ),
            "user": data.get("SubjectUserName"), "user_domain": data.get("SubjectDomainName"),
        }  # fmt: skip
        fields: dict[str, Any] = {"channel": channel, "provider": _provider(record)}
        if "sysmon" in _provider(record).lower() or "sysmon" in channel.lower():
            event["product"] = "Sysmon"
            _sysmon(code, data, event)
        elif "windows defender" in f"{_provider(record)} {channel}".lower():
            if code in (1116, 1117):
                _antivirus(data, event)
            elif code == 5001:
                event.update(category="configuration", action="config_changed", severity="high",
                             outcome="success", message="Real-time protection was turned off")  # fmt: skip
        elif handler := _HANDLERS.get(code):
            handler(data, event)
        skip = {"SubjectUserSid", "SubjectLogonId", "TargetUserSid", "TargetLogonId", "LogonGuid"}
        if data is not record:
            fields.update({k: v for k, v in data.items() if k not in skip})
        event["fields"] = {**fields, **event.get("fields", {})}
        return event


def _logon(data: Mapping[str, Any], event: Parsed) -> None:
    failed = event["event_code"] == "4625"
    kind = str(data.get("LogonType") or "")
    event.update(
        category="authentication", action="logon", outcome="failure" if failed else "success",
        user=data.get("TargetUserName"), user_domain=data.get("TargetDomainName"),
        src_ip=data.get("IpAddress"), src_port=data.get("IpPort"), process=data.get("ProcessName"),
        severity="low" if failed else "informational",
        message=f"{'Failed' if failed else 'Successful'} {LOGON_TYPES.get(kind, 'type ' + kind)} "
        f"logon of {data.get('TargetUserName')}",
    )  # fmt: skip
    if kind == "5" or str(data.get("TargetUserName") or "").endswith("$"):
        # Services and computers log on all day. They stay searchable, but are not "logons".
        event["action"] = "other"


def _kerberos(data: Mapping[str, Any], event: Parsed) -> None:
    failed = str(data.get("Status") or "0x0").lower() not in ("0x0", "0")
    event.update(
        category="authentication", outcome="failure" if failed or event["event_code"] == "4771"
        else "success",
        action="logon" if event["event_code"] in ("4771", "4776") or failed else "other",
        user=data.get("TargetUserName"), user_domain=data.get("TargetDomainName"),
        src_ip=data.get("IpAddress"), src_port=data.get("IpPort"),
        severity="low" if failed else "informational",
        fields={"service": data.get("ServiceName")},
    )  # fmt: skip
    if event["event_code"] == "4769":  # a ticket for a service: that is the target
        event["target_user"] = data.get("ServiceName")


def _simple(
    category: str, action: str, severity: str
) -> Callable[[Mapping[str, Any], Parsed], None]:
    def handler(data: Mapping[str, Any], event: Parsed) -> None:
        event.update(category=category, action=action, severity=severity, outcome="success")
        if target := data.get("TargetUserName"):
            event["target_user"] = target

    return handler


def _group(data: Mapping[str, Any], event: Parsed) -> None:
    group = str(data.get("TargetUserName") or "")
    marker = f"{group} {data.get('TargetSid') or ''}".lower()
    privileged = any(word in marker for word in _PRIVILEGED)
    added = event["event_code"] in ("4728", "4732", "4756")
    member = str(data.get("MemberName") or "")
    # CN=Alice Smith,OU=... when it is a domain account, otherwise only the SID is known.
    name = member.split(",", 1)[0].removeprefix("CN=") if member not in ("", "-") else ""
    event.update(
        category="identity", outcome="success", target_user=name or data.get("MemberSid"),
        action="group_member_added" if added else "group_member_removed",
        severity="high" if privileged and added else "low", fields={"group": group},
        message=f"Member {'added to' if added else 'removed from'} group {group}",
    )  # fmt: skip


def _process(data: Mapping[str, Any], event: Parsed) -> None:
    event.update(
        category="process", action="process_start", outcome="success",
        process=data.get("NewProcessName"), process_path=data.get("NewProcessName"),
        command_line=data.get("CommandLine"), parent_process=data.get("ParentProcessName"),
        message=f"Process started: {data.get('NewProcessName')}",
    )  # fmt: skip


def _service(data: Mapping[str, Any], event: Parsed) -> None:
    event.update(
        category="configuration", action="service_installed", outcome="success", severity="medium",
        process_path=data.get("ImagePath"), command_line=data.get("ImagePath"),
        user=data.get("AccountName"), fields={"service": data.get("ServiceName")},
        message=f"Service installed: {data.get('ServiceName')}",
    )  # fmt: skip


def _powershell(data: Mapping[str, Any], event: Parsed) -> None:
    event.update(
        category="process", action="process_start", outcome="success", process="powershell.exe",
        command_line=data.get("ScriptBlockText"), message="PowerShell script block",
    )  # fmt: skip


def _antivirus(data: Mapping[str, Any], event: Parsed) -> None:
    """Microsoft Defender Antivirus: 1116 found something, 1117 acted on it."""
    severity = str(data.get("Severity Name") or "").lower()
    event.update(
        category="threat", action="threat_detected", product="Defender Antivirus",
        outcome="failure" if event["event_code"] == "1117" else "unknown",
        rule_name=data.get("Threat Name"), user=data.get("Detection User"),
        file_path=str(data.get("Path") or "").removeprefix("file:_"),
        severity={"severe": "high", "high": "high", "moderate": "medium"}.get(severity, "medium"),
        message=f"Malware found: {data.get('Threat Name')}",
        fields={"action_taken": data.get("Action Name")},
    )  # fmt: skip


def _log_cleared(data: Mapping[str, Any], event: Parsed) -> None:
    event.update(category="system", action="log_cleared", outcome="success", severity="high",
                 message="The event log was cleared")  # fmt: skip


def _lockout(data: Mapping[str, Any], event: Parsed) -> None:
    event.update(
        category="identity", action="account_locked", outcome="success", severity="medium",
        target_user=data.get("TargetUserName"), user="",
        fields={"caller_computer": data.get("TargetDomainName")},
        message=f"Account locked: {data.get('TargetUserName')}",
    )  # fmt: skip


_HANDLERS: dict[int, Callable[[Mapping[str, Any], Parsed], None]] = {
    4624: _logon, 4625: _logon,
    4768: _kerberos, 4769: _kerberos, 4771: _kerberos, 4776: _kerberos,
    4634: _simple("authentication", "logoff", "informational"),
    4647: _simple("authentication", "logoff", "informational"),
    4648: _simple("authentication", "privilege_use", "informational"),
    4672: _simple("authentication", "privilege_use", "informational"),
    4688: _process,
    4698: _simple("configuration", "task_created", "medium"),
    4720: _simple("identity", "account_created", "low"),
    4722: _simple("identity", "account_changed", "low"),
    4723: _simple("identity", "password_changed", "informational"),
    4724: _simple("identity", "password_changed", "low"),
    4725: _simple("identity", "account_changed", "low"),
    4726: _simple("identity", "account_deleted", "low"),
    4738: _simple("identity", "account_changed", "informational"),
    4728: _group, 4732: _group, 4756: _group, 4729: _group, 4733: _group, 4757: _group,
    4740: _lockout,
    4719: _simple("configuration", "logging_disabled", "high"),
    1102: _log_cleared, 104: _log_cleared,
    4697: _service, 7045: _service,
    4104: _powershell,
}  # fmt: skip


def _hash(value: Any) -> str:
    """SHA256=...,MD5=... : keep the strongest."""
    hashes = dict(part.split("=", 1) for part in str(value or "").split(",") if "=" in part)
    return next((hashes[k] for k in ("SHA256", "SHA1", "MD5") if k in hashes), "")


def _sysmon(code: int, data: Mapping[str, Any], event: Parsed) -> None:
    event.update(
        user=data.get("User"), user_domain="", process=data.get("Image"),
        process_path=data.get("Image"), file_hash=_hash(data.get("Hashes")), outcome="success",
    )  # fmt: skip
    if handler := _SYSMON.get(code):
        handler(data, event)


def _sysmon_process(data: Mapping[str, Any], event: Parsed) -> None:
    event.update(
        category="process", action="process_start", command_line=data.get("CommandLine"),
        parent_process=data.get("ParentImage"), message=f"Process started: {data.get('Image')}",
    )  # fmt: skip


def _sysmon_connection(data: Mapping[str, Any], event: Parsed) -> None:
    event.update(
        category="network", action="connection_allowed", src_ip=data.get("SourceIp"),
        src_port=data.get("SourcePort"), dst_ip=data.get("DestinationIp"),
        dst_port=data.get("DestinationPort"), protocol=data.get("Protocol"),
        domain=data.get("DestinationHostname"),
        message=f"{data.get('Image')} connected to {data.get('DestinationIp')}",
    )  # fmt: skip


def _sysmon_image(data: Mapping[str, Any], event: Parsed) -> None:
    event.update(
        category="process", action="image_loaded", file_path=data.get("ImageLoaded"),
        fields={"signed": str(data.get("Signed", "")).lower(),
                "signature_status": str(data.get("SignatureStatus", "")).lower()},
        message=f"{data.get('Image')} loaded {data.get('ImageLoaded')}",
    )  # fmt: skip


def _sysmon_access(data: Mapping[str, Any], event: Parsed) -> None:
    """8 starts a thread in another process, 10 opens it."""
    injected = event["event_code"] == "8"
    event.update(
        category="process", action="process_injected" if injected else "process_accessed",
        user=data.get("SourceUser"), process=data.get("SourceImage"),
        process_path=data.get("SourceImage"), file_path=data.get("TargetImage"),
        message=f"{data.get('SourceImage')} {'started a thread in' if injected else 'opened'} "
                f"{data.get('TargetImage')}",
    )  # fmt: skip


def _sysmon_file(data: Mapping[str, Any], event: Parsed) -> None:
    event.update(category="file", action="file_changed", file_path=data.get("TargetFilename"),
                 message=f"File written: {data.get('TargetFilename')}")  # fmt: skip


def _sysmon_registry(data: Mapping[str, Any], event: Parsed) -> None:
    event.update(
        category="configuration", action="registry_changed", file_path=data.get("TargetObject"),
        command_line=data.get("Details"), message=f"Registry changed: {data.get('TargetObject')}",
    )  # fmt: skip


def _sysmon_dns(data: Mapping[str, Any], event: Parsed) -> None:
    event.update(category="dns", action="dns_query", domain=data.get("QueryName"),
                 message=f"DNS query for {data.get('QueryName')}")  # fmt: skip


_SYSMON: dict[int, Callable[[Mapping[str, Any], Parsed], None]] = {
    1: _sysmon_process, 3: _sysmon_connection, 7: _sysmon_image, 8: _sysmon_access,
    10: _sysmon_access, 11: _sysmon_file, 12: _sysmon_registry, 13: _sysmon_registry,
    14: _sysmon_registry, 22: _sysmon_dns, 23: _sysmon_file, 26: _sysmon_file,
}  # fmt: skip
