"""SNMP version 3 traps: who sent it is proven, and it can be encrypted (RFC 3414, 3826, 7860).

Without a key a packet is refused before anything in it is used. An old packet that somebody
recorded is refused too, because each sender counts its restarts and the seconds since then.
"""

import hashlib
import hmac
from typing import Any

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

try:  # moved in cryptography 47
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:
    from cryptography.hazmat.primitives.ciphers.modes import CFB

from app.siem.snmp import SnmpError, _items, _tlv, read_pdu

# name: (hash, bytes of the signature that are sent)
HASHES = {"sha1": ("sha1", 12), "sha256": ("sha256", 24), "sha384": ("sha384", 32),
          "sha512": ("sha512", 48)}  # fmt: skip
KEY_BYTES = {"aes128": 16, "aes256": 32}
WINDOW = 150  # seconds, from the standard
MAX_ENGINES = 10_000


def _master_key(password: str, name: str) -> bytes:
    secret = password.encode()
    repeated = secret * (1_048_576 // len(secret) + 1)
    return hashlib.new(name, repeated[:1_048_576]).digest()


class TrapUser:
    """One user of a group of devices. `engines` limits who may use it."""

    def __init__(
        self, name: str, auth_password: str, privacy_password: str = "", *,
        auth: str = "sha256", privacy: str = "aes128", engines: frozenset[bytes] = frozenset(),
    ) -> None:  # fmt: skip
        self.name = name.encode()
        self.hash, self.length = HASHES[auth]
        self.key_bytes = KEY_BYTES[privacy]
        if privacy_password and hashlib.new(self.hash).digest_size < self.key_bytes:
            raise SnmpError("AES-256 needs SHA-256 or longer")
        self.engines = engines
        self._auth = _master_key(auth_password, self.hash)
        self._privacy = _master_key(privacy_password, self.hash) if privacy_password else b""
        self._seen: dict[bytes, tuple[int, int]] = {}

    def _local(self, master: bytes, engine: bytes) -> bytes:
        return hashlib.new(self.hash, master + engine + master).digest()

    def decode(self, data: bytes) -> dict[str, Any]:
        tag, body, _ = _tlv(data, 0)
        parts = _items(body)
        if tag != 0x30 or len(parts) != 4 or int.from_bytes(parts[0][1]) != 3:
            raise SnmpError("this is not an SNMP message of version 3")
        header = _items(parts[1][1])
        if len(header) != 4 or len(header[2][1]) != 1 or int.from_bytes(header[3][1]) != 3:
            raise SnmpError("another security model is used")
        flags = header[2][1][0]
        _, security, _ = _tlv(parts[2][1], 0)
        fields = _items(security)
        if len(fields) != 6:
            raise SnmpError("the security part is incomplete")
        engine, boots, seconds, user, signature, salt = (value for _, value in fields)
        if not hmac.compare_digest(user, self.name):
            raise SnmpError("unknown user")
        if self.engines and engine not in self.engines:
            raise SnmpError("this device may not use this user")
        if not flags & 1:
            raise SnmpError("the trap is not signed")
        if not 5 <= len(engine) <= 32 or len(signature) != self.length:
            raise SnmpError("the signature has another form")
        # The signature is made with zeros in its own place. Its place is found from the start of
        # the message, so the same bytes elsewhere do not matter.
        start = data.index(parts[2][1]) + _offset(parts[2][1])
        if data[start : start + self.length] != signature:
            raise SnmpError("the signature has another form")
        blank = data[:start] + bytes(self.length) + data[start + self.length :]
        wanted = hmac.new(self._local(self._auth, engine), blank, self.hash).digest()
        if not hmac.compare_digest(wanted[: self.length], signature):
            raise SnmpError("the signature is wrong")
        self._in_time(engine, int.from_bytes(boots), int.from_bytes(seconds))
        scoped = parts[3]
        if self._privacy and not flags & 2:
            raise SnmpError("the trap is not encrypted, and this user requires it")
        if flags & 2:
            scoped = self._decrypt(engine, boots, seconds, salt, scoped)
        if scoped[0] != 0x30:
            raise SnmpError("the content cannot be read. Is the privacy password right?")
        content = _items(scoped[1])
        if len(content) != 3 or content[2][0] != 0xA7:
            raise SnmpError("only traps are accepted")
        record = read_pdu(content[2][0], content[2][1], "3")
        return {**record, "engine_id": engine.hex(), "security_name": self.name.decode(),
                "encrypted": bool(flags & 2)}  # fmt: skip

    def _in_time(self, engine: bytes, boots: int, seconds: int) -> None:
        known = self._seen.get(engine)
        if known and (boots < known[0] or (boots == known[0] and seconds < known[1] - WINDOW)):
            raise SnmpError("the trap is old, so it may be a copy")
        if boots >= 2**31 - 1:
            raise SnmpError("the counter of the device is exhausted")
        if known is None and len(self._seen) >= MAX_ENGINES:
            raise SnmpError("too many devices use this user")
        if known is None or (boots, seconds) > known:
            self._seen[engine] = boots, seconds

    def _decrypt(
        self, engine: bytes, boots: bytes, seconds: bytes, salt: bytes, scoped: tuple[int, bytes]
    ) -> tuple[int, bytes]:
        if not self._privacy:
            raise SnmpError("the trap is encrypted, and this user has no privacy password")
        if scoped[0] != 0x04 or len(salt) != 8:
            raise SnmpError("the encrypted part has another form")
        start = int.from_bytes(boots).to_bytes(4) + int.from_bytes(seconds).to_bytes(4) + salt
        key = self._local(self._privacy, engine)[: self.key_bytes]
        reader = Cipher(algorithms.AES(key), CFB(start)).decryptor()
        tag, value, _ = _tlv(reader.update(scoped[1]) + reader.finalize(), 0)
        return tag, value


def _offset(security: bytes) -> int:
    """Where the signature starts inside of the security part."""
    _, body, end = _tlv(security, 0)
    position = 0
    for _ in range(5):
        _, value, position = _tlv(body, position)
    return end - len(body) + position - len(value)
