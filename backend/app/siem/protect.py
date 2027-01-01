"""What must not be stored from payment systems, and what is stored as a token.

Three things happen before a record is parsed, so the original text that is kept is the cleaned one:

1. Secrets are removed: PINs, card verification values, track data, passwords and key material.
2. Card numbers become a token with the last four digits.
3. References of payments, accounts and customers become tokens. The same reference always gives the
   same token within a tenant, so events still belong together, and nobody can turn it back.

The tokens need DATA_TOKEN_KEY. Without it the references are removed, which is safe, and then
rules cannot join the events of one payment.
"""

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from typing import Any

from pydantic import SecretStr

from app.core.config import PLACEHOLDER_PREFIX

REMOVED = "[removed]"
NO_KEY = "[removed:DATA_TOKEN_KEY-is-not-set]"
MAX_DEPTH = 12
MARK = "bank_event"  # the key that begins a record in the format of OriSOC

# Compared without case, dashes and underscores.
SECRETS = frozenset({
    "pin", "pinblock", "encryptedpin", "pinoffset", "cvv", "cvv2", "cvc", "cvc2", "cvn", "cid",
    "cardverificationvalue", "track", "track1", "track2", "track3", "trackdata", "de35", "de36",
    "de45", "de52", "de55", "password", "passwd", "passphrase", "secret", "clientsecret", "token",
    "accesstoken", "refreshtoken", "sessiontoken", "otp", "onetimepassword", "authenticationcode",
    "privatekey", "keyvalue", "keymaterial", "keyblock", "clearkey", "component", "keycomponent",
    "masterkey", "zmk", "tmk", "zpk", "tpk", "pvk", "cvk", "biometric", "securityanswer",
})  # fmt: skip
# Key: what the token begins with.
TOKENS = {
    "transaction": "txn", "transactionid": "txn", "transactionref": "txn", "reference": "txn",
    "paymentid": "txn", "uetr": "txn", "endtoendid": "txn", "instrid": "txn", "txid": "txn",
    "originaltransaction": "txn", "de37": "txn",
    "account": "acc", "fromaccount": "acc", "toaccount": "acc", "accountnumber": "acc",
    "iban": "acc", "debitaccount": "acc", "creditaccount": "acc", "de102": "acc", "de103": "acc",
    "customer": "cus", "customerid": "cus", "customernumber": "cus", "nationalid": "cus",
    "beneficiary": "ben", "beneficiaryid": "ben", "beneficiaryaccount": "acc",
    "card": "crd", "cardnumber": "crd", "pan": "crd", "de2": "crd",
}  # fmt: skip
# Names, addresses and free words of customers. Nothing in a detection needs them.
PERSONAL = frozenset({
    "customername", "beneficiaryname", "accountname", "holdername", "cardholder", "phone",
    "mobile", "email", "address", "dateofbirth", "remittance", "remittanceinformation",
    "purposetext", "narrative", "de43",
})  # fmt: skip

_TOKEN = re.compile(r"(?:txn|acc|cus|ben|crd)_[0-9a-f]{20}(?:_\d{4})?")
_CARD = re.compile(r"(?<![\w.-])(?:\d[ -]?){12,18}\d(?![\w-])")
_XML_TEXT = {
    "txn": (
        "InstrId",
        "EndToEndId",
        "TxId",
        "UETR",
        "OrgnlEndToEndId",
        "OrgnlTxId",
        "OrgnlInstrId",
    ),
    "acc": ("IBAN",),
}
_XML_GONE = ("Nm", "Ustrd", "AdrLine", "StrtNm", "BldgNb", "PstCd", "TwnNm", "PhneNb", "MobNb",
             "EmailAdr", "BirthDt", "CityOfBirth")  # fmt: skip
_XML_OTHER = re.compile(
    r"(<(?:\w+:)?(?:DbtrAcct|CdtrAcct)>.*?<(?:\w+:)?Id>)([^<>]+)(</)", re.DOTALL
)


def _plain(key: str) -> str:
    return re.sub(r"[-_ .]", "", key).lower()


def is_card_number(digits: str) -> bool:
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        number = int(char)
        if index % 2:
            number = number * 2 - 9 if number > 4 else number * 2
        total += number
    return total % 10 == 0


class Protector:
    def __init__(
        self, key: SecretStr | None = None, scope: str = "", *, cards_everywhere: bool = False
    ) -> None:
        secret = key.get_secret_value().encode() if key else b""
        if secret.startswith(PLACEHOLDER_PREFIX.encode()):
            secret = b""  # everybody knows this one
        # A key for each tenant, so the same payment in two tenants has two tokens.
        self._key = hmac.new(secret, f"orisoc {scope}".encode(), hashlib.sha256).digest() if (
            secret) else b""  # fmt: skip
        self.cards_everywhere = cards_everywhere

    @property
    def has_key(self) -> bool:
        return bool(self._key)

    def token(self, kind: str, value: Any) -> str:
        text = re.sub(r"\s", "", str(value))
        if not text or _TOKEN.fullmatch(text) or text.startswith(REMOVED[:-1]):
            return text if text else ""
        if not self._key:
            return NO_KEY
        digest = hmac.new(self._key, f"{kind}:{text.upper()}".encode(), hashlib.sha256)
        last = f"_{text[-4:]}" if kind == "crd" and text[-4:].isdigit() else ""
        return f"{kind}_{digest.hexdigest()[:20]}{last}"

    def clean(self, payload: str | Mapping[str, Any]) -> str | dict[str, Any]:
        if isinstance(payload, str):
            return self._line(payload)
        record = dict(payload)
        if is_banking(record):
            return self._record(record)
        return self._cards_in(record) if self.cards_everywhere else record

    def _line(self, text: str) -> str:
        start = text.find("{")
        if start >= 0 and (f'"{MARK}"' in text or '"mti"' in text.lower()):
            try:
                record = json.loads(text[start:])
            except (ValueError, RecursionError):
                # It names itself a payment record and cannot be read, so nothing of it is safe.
                return f"{text[:start]}{REMOVED} A payment record that is not valid JSON."
            if isinstance(record, dict) and is_banking(record):
                cleaned = json.dumps(
                    self._record(record), ensure_ascii=False, separators=(",", ":")
                )
                return f"{self.cards(text[:start])}{cleaned}"
        if "urn:iso:std:iso:20022:" in text:
            return self._message(text)
        return self.cards(text) if self.cards_everywhere else text

    def _record(self, record: Mapping[str, Any], depth: int = 0) -> dict[str, Any]:
        cleaned: dict[str, Any] = {}
        for key, value in record.items():
            plain = _plain(str(key))
            if plain in SECRETS or plain in PERSONAL or depth > MAX_DEPTH:
                cleaned[str(key)] = REMOVED if value not in (None, "") else value
            elif plain in TOKENS and not isinstance(value, dict | list):
                cleaned[str(key)] = self.token(TOKENS[plain], value) if value is not None else ""
            else:
                cleaned[str(key)] = self._any(value, depth)
        return cleaned

    def _any(self, value: Any, depth: int) -> Any:
        if isinstance(value, Mapping):
            return self._record(value, depth + 1)
        if isinstance(value, list):
            return [self._any(v, depth + 1) for v in value[:1000]]
        return self.cards(value) if isinstance(value, str) else value

    def _cards_in(self, value: Any, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            return REMOVED
        if isinstance(value, Mapping):
            return {str(k): self._cards_in(v, depth + 1) for k, v in value.items()}
        if isinstance(value, list):
            return [self._cards_in(v, depth + 1) for v in value]
        if isinstance(value, int) and not isinstance(value, bool) and is_card_number(str(value)):
            return self.token("crd", value)
        return self.cards(value) if isinstance(value, str) else value

    def cards(self, text: str) -> str:
        def replace(match: re.Match[str]) -> str:
            digits = re.sub(r"[ -]", "", match[0])
            return self.token("crd", digits) if is_card_number(digits) else match[0]

        return _CARD.sub(replace, text)

    def _message(self, text: str) -> str:
        """A payment message in XML. Names and free words go, references become tokens."""
        for kind, names in _XML_TEXT.items():
            pattern = rf"(<(?:\w+:)?(?:{'|'.join(names)})>)([^<>]*)(</)"

            def replace(match: re.Match[str], kind: str = kind) -> str:
                return f"{match[1]}{self.token(kind, match[2])}{match[3]}"

            text = re.sub(pattern, replace, text)
        text = _XML_OTHER.sub(lambda m: f"{m[1]}{self.token('acc', m[2])}{m[3]}", text)
        text = re.sub(rf"(<(?:\w+:)?(?:{'|'.join(_XML_GONE)})>)[^<>]+(</)", rf"\1{REMOVED}\2", text)
        return self.cards(text)


def is_banking(record: Mapping[str, Any]) -> bool:
    return MARK in record or any(str(k).lower() == "mti" for k in record)
