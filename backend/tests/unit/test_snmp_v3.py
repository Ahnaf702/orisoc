"""Signed and encrypted traps. pysnmp, which others wrote, makes the packets."""

import asyncio
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.siem.inputs.base import Setup
from app.siem.inputs.infrastructure import SnmpTrapInput
from app.siem.snmp import SnmpError
from app.siem.snmp_v3 import TrapUser

AUTH, PRIVACY = "auth-password-1", "privacy-password-1"


def packet(
    *, user: str = "traps", auth: str | None = AUTH, privacy: str | None = PRIVACY,
    hashed: str = "SHA256", cipher: str = "aes128", engine: Any = None, port: int = 0,
) -> bytes:  # fmt: skip
    """What a device sends for a link that went down."""
    from pysnmp.hlapi.v3arch import asyncio as snmp

    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind(("127.0.0.1", 0))
    listener.settimeout(5)
    hashes = {"SHA1": snmp.usmHMACSHAAuthProtocol, "SHA256": snmp.usmHMAC192SHA256AuthProtocol,
              "SHA512": snmp.usmHMAC384SHA512AuthProtocol}  # fmt: skip
    ciphers = {"aes128": snmp.usmAesCfb128Protocol, "aes256": snmp.usmAesCfb256Protocol}
    more: dict[str, Any] = {}
    if auth:
        more |= {"authKey": auth, "authProtocol": hashes[hashed]}
    if privacy:
        more |= {"privKey": privacy, "privProtocol": ciphers[cipher]}

    async def send() -> None:
        target = await snmp.UdpTransportTarget.create(("127.0.0.1", port or
                                                       listener.getsockname()[1]))  # fmt: skip
        trap = snmp.NotificationType(snmp.ObjectIdentity("1.3.6.1.6.3.1.1.5.3")).add_varbinds(
            ("1.3.6.1.2.1.1.5.0", snmp.OctetString("core-switch"))
        )
        await snmp.send_notification(engine or snmp.SnmpEngine(), snmp.UsmUserData(user, **more),  # noqa: S509
                                     target, snmp.ContextData(), "trap", trap)  # fmt: skip

    asyncio.run(send())
    return b"" if port else listener.recvfrom(65_535)[0]


@pytest.mark.parametrize(("hashed", "cipher"), [
    ("SHA256", "aes128"), ("SHA256", "aes256"), ("SHA512", "aes256"), ("SHA1", "aes128"),
])  # fmt: skip
def test_a_signed_and_encrypted_trap(hashed: str, cipher: str) -> None:
    data = packet(hashed=hashed, cipher=cipher)
    assert b"core-switch" not in data
    user = TrapUser("traps", AUTH, PRIVACY, auth=hashed.lower(), privacy=cipher)
    found = user.decode(data)
    assert found["trap"] == "linkDown"
    assert found["variables"]["1.3.6.1.2.1.1.5.0"] == "core-switch"
    assert (found["snmp_version"], found["encrypted"]) == ("3", True)


def test_only_signed_when_no_privacy_is_asked_for() -> None:
    data = packet(privacy=None)
    assert TrapUser("traps", AUTH).decode(data)["encrypted"] is False
    with pytest.raises(SnmpError, match="not encrypted"):
        TrapUser("traps", AUTH, PRIVACY).decode(data)


@pytest.mark.parametrize(("sent", "user", "why"), [
    ({"auth": "another-password"}, {}, "signature is wrong"),
    ({"user": "stranger"}, {}, "unknown user"),
    ({"auth": None, "privacy": None}, {}, "not signed"),
    ({}, {"engines": frozenset([b"12345"])}, "may not use"),
    ({}, {"auth": "sha512"}, "another form"),
])  # fmt: skip
def test_what_is_refused(sent: dict[str, Any], user: dict[str, Any], why: str) -> None:
    with pytest.raises(SnmpError, match=why):
        TrapUser("traps", AUTH, PRIVACY, **user).decode(packet(**sent))


def test_a_wrong_privacy_password_and_a_changed_byte() -> None:
    data = packet()
    with pytest.raises(SnmpError):
        TrapUser("traps", AUTH, "another-privacy-1").decode(data)
    for position in (len(data) - 1, len(data) // 2):
        changed = bytearray(data)
        changed[position] ^= 1
        with pytest.raises(SnmpError):
            TrapUser("traps", AUTH, PRIVACY).decode(bytes(changed))
    for length in range(len(data)):
        with pytest.raises(SnmpError):
            TrapUser("traps", AUTH, PRIVACY).decode(data[:length])


def test_a_recorded_trap_is_refused_later() -> None:
    from pysnmp.hlapi.v3arch.asyncio import SnmpEngine

    user, engine = TrapUser("traps", AUTH, PRIVACY), SnmpEngine()
    data = packet(engine=engine)
    first = user.decode(data)
    number = bytes.fromhex(first["engine_id"])
    boots, seconds = user._seen[number]
    user._seen[number] = boots, seconds + 151
    with pytest.raises(SnmpError, match="copy"):
        user.decode(data)
    user._seen[number] = boots + 1, 0
    with pytest.raises(SnmpError, match="copy"):
        user.decode(data)


def test_the_input_takes_traps_and_says_why_it_refuses() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    passwords = {"a": AUTH, "p": PRIVACY}
    setup = Setup(Path("/none"), Path("/none"), "default", httpx.Client(), passwords.get)

    def make(**values: Any) -> SnmpTrapInput:
        return SnmpTrapInput(SnmpTrapInput.Settings(**{
            "username": "traps", "auth_password_file": "a", "privacy_password_file": "p",
            "port": port, "senders": ["127.0.0.0/8"], **values}), setup)  # fmt: skip

    traps = make()
    assert traps.fetch({}).records == []
    packet(port=port)
    packet(port=port, auth="another-password")
    found = traps.fetch({})
    assert [(r["trap"], r["agent"]) for r in found.records if isinstance(r, dict)] == [
        ("linkDown", "127.0.0.1")]  # fmt: skip
    assert (found.refused, found.why) == (1, "the signature is wrong")
    assert PRIVACY not in str(found.records)
    # A new password is a new object, so the old one stops to work.
    traps.close()
    passwords["a"] = "rotated-password-1"
    traps = make()
    traps.fetch({})
    packet(port=port)
    packet(port=port, auth="rotated-password-1")
    found = traps.fetch({})
    assert (len(found.records), found.refused) == (1, 1)
    traps.close()
    other = make(senders=["10.0.0.0/8"])
    other.fetch({})
    packet(port=port, auth="rotated-password-1")
    assert other.fetch({}).why == "this sender is not allowed"
    other.close()
    with pytest.raises(ValueError, match="AES-256"):
        make(auth_protocol="sha1", privacy_protocol="aes256")


@pytest.mark.skipif(not shutil.which("snmptrap"), reason="net-snmp is not installed")
@pytest.mark.parametrize(("auth", "hashed", "privacy", "cipher"), [
    ("SHA", "sha1", "AES", "aes128"), ("SHA-256", "sha256", "AES", "aes128"),
    ("SHA-512", "sha512", "AES-256", "aes256")])  # fmt: skip
def test_traps_of_net_snmp(auth: str, hashed: str, privacy: str, cipher: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(5)
        subprocess.run(  # noqa: S603
            ["snmptrap", "-v3", "-l", "authPriv", "-u", "traps", "-a", auth, "-A", AUTH,  # noqa: S607
             "-x", privacy, "-X", PRIVACY, "-e", "0x8000000001020304",
             f"127.0.0.1:{listener.getsockname()[1]}", "42", "1.3.6.1.6.3.1.1.5.3",
             "1.3.6.1.2.1.2.2.1.1.7", "i", "7"], check=True, capture_output=True)  # fmt: skip
        found = TrapUser("traps", AUTH, PRIVACY, auth=hashed, privacy=cipher).decode(
            listener.recv(9000)
        )
    assert found["trap"] == "linkDown"
