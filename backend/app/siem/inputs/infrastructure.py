"""Virtualization and network devices."""

import asyncio
import ipaddress
import logging
import socket
import ssl
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, Self

from pydantic import Field, StringConstraints, field_validator, model_validator

from app.siem.inputs.base import (
    Common,
    Fetched,
    Host,
    Input,
    InputError,
    Records,
    SecretName,
    Setup,
    register,
)
from app.siem.snmp import SnmpError
from app.siem.snmp_v3 import TrapUser

logger = logging.getLogger("inputs")


@register
class VmwareInput(Input):
    kind, title = "vmware", "VMware vCenter and ESXi events"

    class Settings(Common):
        host: Host
        port: int = Field(default=443, ge=1, le=65535)
        username: str = Field(max_length=200)
        password_file: SecretName
        verify_certificate: bool = True

    def fetch(self, position: dict[str, Any]) -> Fetched:
        from pyVim.connect import Disconnect, SmartConnect
        from pyVmomi import vim, vmodl

        s = self.s
        since = datetime.fromisoformat(position["since"]) if "since" in position else (
            datetime.now(UTC) - timedelta(hours=1))  # fmt: skip
        last = int(position.get("key", 0))
        try:
            service = SmartConnect(  # type: ignore[no-untyped-call]
                host=s.host, port=s.port, user=s.username,
                pwd=self.setup.secret(s.password_file),
                disableSslCertValidation=not s.verify_certificate,
            )  # fmt: skip
        except (vim.fault.InvalidLogin, vmodl.MethodFault, OSError, ssl.SSLError) as exc:
            kind: Literal["auth", "network"] = (
                "auth" if isinstance(exc, vim.fault.InvalidLogin) else "network"
            )
            raise InputError(f"VMware: {type(exc).__name__}", kind) from exc
        try:
            period = vim.event.EventFilterSpec.ByTime(  # type: ignore[no-untyped-call]
                beginTime=since
            )
            collector = service.content.eventManager.CreateCollectorForEvents(
                vim.event.EventFilterSpec(time=period)  # type: ignore[no-untyped-call]
            )
            collector.RewindCollector()
            events: list[Any] = []
            while len(events) < s.batch and (page := collector.ReadNextEvents(100)):
                events += page
            collector.DestroyCollector()
        except vmodl.MethodFault as exc:
            raise InputError(f"VMware: {type(exc).__name__}") from exc
        finally:
            Disconnect(service)  # type: ignore[no-untyped-call]
        records: Records = []
        for event in sorted(events, key=lambda e: e.key):
            if event.key <= last:
                continue
            last, since = event.key, max(since, event.createdTime)
            records.append(_vmware_record(event))
        return Fetched(records, {"key": last, "since": since.isoformat()})


def _vmware_record(event: Any) -> dict[str, Any]:
    """The fields that the json parser of the pipeline knows."""
    name = type(event).__name__.rsplit(".", 1)[-1]
    failed = "BadUsername" in name or "Fail" in name or "Denied" in name
    record: dict[str, Any] = {
        "timestamp": event.createdTime.isoformat(), "product": "vSphere", "vendor": "VMware",
        "event_code": name, "message": event.fullFormattedMessage or name, "user": event.userName,
        "host": event.host.name if event.host else (event.vm.name if event.vm else ""),
        "severity": "medium" if failed else "informational",
        "outcome": "failure" if failed else "success", "action": "api_call", "category": "cloud",
    }  # fmt: skip
    if "Login" in name:
        record |= {"action": "logon", "category": "authentication",
                   "src_ip": getattr(event, "ipAddress", "")}  # fmt: skip
    if event.vm:
        record["virtual_machine"] = event.vm.name
    return record


Oid = Annotated[str, StringConstraints(pattern=r"^\.?1(\.\d{1,10}){2,40}$")]
Label = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,40}$")]
_HASHES = {"SHA": "usmHMACSHAAuthProtocol", "SHA256": "usmHMAC192SHA256AuthProtocol",
           "SHA512": "usmHMAC384SHA512AuthProtocol", "MD5": "usmHMACMD5AuthProtocol"}  # fmt: skip
_CIPHERS = {"AES": "usmAesCfb128Protocol", "AES256": "usmAesCfb256Protocol",
            "DES": "usmDESPrivProtocol"}  # fmt: skip
MAX_CELLS = 2000


@register
class SnmpInput(Input):
    """Asks devices for values, and reports when a watched one changes, such as a port that goes
    down. Traps arrive at the collector instead."""

    kind, title = "snmp", "SNMP polling (versions 2c and 3)"

    class Settings(Common):
        hosts: list[Host] = Field(min_length=1, max_length=200)
        port: int = Field(default=161, ge=1, le=65535)
        version: Literal["2c", "3"] = "3"
        community_file: SecretName = ""  # version 2c
        username: str = Field(default="", max_length=64)  # version 3
        auth_protocol: Literal["SHA", "SHA256", "SHA512", "MD5"] = "SHA256"
        auth_file: SecretName = ""
        privacy_protocol: Literal["AES", "AES256", "DES"] = "AES"
        privacy_file: SecretName = ""
        values: dict[Label, Oid] = Field(
            default={"uptime": "1.3.6.1.2.1.1.3.0", "name": "1.3.6.1.2.1.1.5.0"}, max_length=60
        )
        # Whole columns. A change in one of them is an event of its own.
        watch: dict[Label, Oid] = Field(
            default={"interface_status": "1.3.6.1.2.1.2.2.1.8"}, max_length=20
        )
        only_changes: bool = False
        interval_seconds: int = Field(default=300, ge=10, le=86_400)

        @model_validator(mode="after")
        def _login(self) -> Self:
            if self.version == "2c" and not self.community_file:
                raise ValueError("version 2c needs community_file")
            if self.version == "3" and not self.username:
                raise ValueError("version 3 needs username")
            if self.privacy_file and not self.auth_file:
                raise ValueError("privacy needs auth_file too")
            return self

    def fetch(self, position: dict[str, Any]) -> Fetched:
        answers = asyncio.run(self._ask_all())
        before = position.get("watched", {})
        records: Records = []
        watched = dict(before)
        failures = [a for a in answers.values() if isinstance(a, InputError)]
        if failures and len(failures) == len(answers):
            raise failures[0]
        now = datetime.now(UTC).isoformat()
        for host, answer in answers.items():
            if isinstance(answer, InputError):
                records.append({"snmp_poll": "failed", "agent": host, "timestamp": now,
                                "error": str(answer)})  # fmt: skip
                continue
            values, table = answer
            old = before.get(host) or table  # the first answer is only the start
            changed = {k: [old.get(k), v] for k, v in table.items() if old.get(k) != v}
            if changed or not self.s.only_changes:
                records.append({"snmp_poll": "changed" if changed else "values", "agent": host,
                                "timestamp": now, "values": values,
                                "changed": changed})  # fmt: skip
            watched[host] = table
        return Fetched(records, {"watched": watched})

    async def _ask_all(self) -> dict[str, Any]:
        from pysnmp.hlapi.v3arch.asyncio import SnmpEngine

        engine = SnmpEngine()
        gate = asyncio.Semaphore(20)

        async def ask(host: str) -> Any:
            async with gate:
                try:
                    return await self._ask(engine, host)
                except InputError as exc:
                    return exc

        try:
            found = await asyncio.gather(*(ask(host) for host in self.s.hosts))
        finally:
            engine.close_dispatcher()
        return dict(zip(self.s.hosts, found, strict=True))

    def _login(self) -> Any:
        from pysnmp.hlapi.v3arch import asyncio as snmp

        s = self.s
        if s.version == "2c":
            # Many devices offer nothing else. The documentation recommends version 3.
            secret = self.setup.secret(s.community_file)
            return snmp.CommunityData(secret, mpModel=1)  # noqa: S508
        more: dict[str, Any] = {}
        if s.auth_file:
            more |= {"authKey": self.setup.secret(s.auth_file),
                     "authProtocol": getattr(snmp, _HASHES[s.auth_protocol])}  # fmt: skip
        if s.privacy_file:
            more |= {"privKey": self.setup.secret(s.privacy_file),
                     "privProtocol": getattr(snmp, _CIPHERS[s.privacy_protocol])}  # fmt: skip
        return snmp.UsmUserData(s.username, **more)  # noqa: S509  # as the device allows

    async def _ask(self, engine: Any, host: str) -> tuple[dict[str, str], dict[str, str]]:
        from pysnmp.hlapi.v3arch import asyncio as snmp

        login = self._login()
        target = await snmp.UdpTransportTarget.create((host, self.s.port), timeout=2, retries=2)
        names = {oid.lstrip("."): label for label, oid in self.s.values.items()}
        objects = [snmp.ObjectType(snmp.ObjectIdentity(oid)) for oid in names]
        values: dict[str, str] = {}
        if objects:
            values = {
                names.get(str(oid), str(oid)): value.prettyPrint()
                for oid, value in self._checked(
                    host, await snmp.get_cmd(engine, login, target, snmp.ContextData(), *objects)
                )
            }
        table: dict[str, str] = {}
        for label, column in self.s.watch.items():
            root = column.lstrip(".")
            async for answer in snmp.bulk_walk_cmd(
                engine, login, target, snmp.ContextData(), 0, 25,
                snmp.ObjectType(snmp.ObjectIdentity(root)), lexicographicMode=False,
            ):  # fmt: skip
                for oid, value in self._checked(host, answer):
                    if str(oid).startswith(root + ".") and len(table) < MAX_CELLS:
                        table[f"{label}.{str(oid)[len(root) + 1 :]}"] = value.prettyPrint()
        return values, table

    @staticmethod
    def _checked(host: str, answer: Any) -> Any:
        problem, status, _index, found = answer
        if problem:
            text = str(problem)
            refused = any(w in text.lower() for w in ("user", "digest", "decrypt", "authori"))
            raise InputError(f"{host}: {text}", "auth" if refused else "network")
        if status:
            raise InputError(f"{host}: {status.prettyPrint()}", "api")
        return found


@register
class SnmpTrapInput(Input):
    """Waits for signed traps on a port. Versions 1 and 2c arrive at the collector, without keys."""

    kind, title = "snmp_v3_trap", "SNMP version 3 traps"

    class Settings(Common):
        username: str = Field(min_length=1, max_length=32, pattern=r"^[!-~]+$")
        auth_password_file: SecretName = Field(min_length=1)
        auth_protocol: Literal["sha1", "sha256", "sha384", "sha512"] = "sha256"
        privacy_password_file: SecretName = ""  # empty: signed, but not encrypted
        privacy_protocol: Literal["aes128", "aes256"] = "aes128"
        senders: list[str] = Field(default_factory=list, max_length=100)  # networks, empty: all
        engine_ids: list[Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{10,64}$")]] = (
            Field(default_factory=list, max_length=1000)
        )
        port: int = Field(default=5163, ge=1024, le=65535)
        interval_seconds: int = Field(default=5, ge=5, le=86_400)

        @field_validator("senders")
        @classmethod
        def _networks(cls, values: list[str]) -> list[str]:
            return [str(ipaddress.ip_network(v, strict=False)) for v in values]

        @model_validator(mode="after")
        def _long_enough(self) -> Self:
            if self.privacy_protocol == "aes256" and self.auth_protocol == "sha1":
                raise ValueError("AES-256 needs SHA-256 or longer for the signature.")
            return self

    def __init__(self, settings: Any, setup: Setup) -> None:
        super().__init__(settings, setup)
        self._socket: socket.socket | None = None
        self._user: TrapUser | None = None
        self._networks = [ipaddress.ip_network(n) for n in settings.senders]
        self.last_refusal = ""

    def _open(self) -> socket.socket:
        if self._socket is None:
            s = self.s
            passwords = [self.setup.secret(s.auth_password_file),
                         self.setup.secret(s.privacy_password_file)]  # fmt: skip
            if any(p and len(p) < 8 for p in passwords) or not passwords[0]:
                raise InputError("The passwords of SNMP version 3 have at least 8 characters.",
                                 "config")  # fmt: skip
            self._user = TrapUser(
                s.username, *passwords, auth=s.auth_protocol, privacy=s.privacy_protocol,
                engines=frozenset(bytes.fromhex(e) for e in s.engine_ids),
            )  # fmt: skip
            found = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                found.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4_000_000)
                found.bind(("0.0.0.0", s.port))  # noqa: S104  # Compose decides who reaches it
            except OSError as exc:
                found.close()
                raise InputError(f"Port {s.port} cannot be used. Another input may have it.",
                                 "config") from exc  # fmt: skip
            found.setblocking(False)
            self._socket = found
        return self._socket

    def fetch(self, position: dict[str, Any]) -> Fetched:
        """What came since the last time. The system keeps it for us until then."""
        listener, refused = self._open(), 0
        records: Records = []
        while len(records) + refused < self.s.batch:
            try:
                data, (sender, _) = listener.recvfrom(65_535)
            except BlockingIOError:
                break
            address = ipaddress.ip_address(sender)
            try:
                if self._networks and not any(address in n for n in self._networks):
                    raise SnmpError("this sender is not allowed")
                assert self._user  # noqa: S101
                record = self._user.decode(data)
            except SnmpError as exc:
                refused += 1
                self.last_refusal = str(exc)
                logger.warning("trap_refused", extra={"sender": sender, "problem": str(exc)})
                continue
            records.append({**record, "agent": sender, "timestamp": datetime.now(UTC).isoformat()})
        return Fetched(records, position, more=len(records) + refused >= self.s.batch,
                       refused=refused, why=self.last_refusal)  # fmt: skip

    def test(self) -> Fetched:
        """Shows that the port and the passwords can be used. A trap comes when it comes."""
        self._open()
        return Fetched([{"snmp_version": "3", "trap": "waiting"}])

    def close(self) -> None:
        if self._socket:
            self._socket.close()
            self._socket = None
