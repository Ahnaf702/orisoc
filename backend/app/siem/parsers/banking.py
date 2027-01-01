"""Events of payment systems: core banking, switches, cards, ATMs, treasury and messages.

Products of banks write no common format, and their manuals are not public. So there is one documented
format that an export can fill (docs/BANKING_GUIDE.md), and two public standards: messages of card
switches by data element, and ISO 20022 payment messages.

References arrive here as tokens, see app/siem/protect.py.
"""

import re
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

from app.siem.parsers.base import Envelope, Parsed, Parser, Record, base, parse_time, register

SYSTEMS = {
    "core_banking": "Core banking", "payment_switch": "Payment switch", "atm": "ATM",
    "card_processing": "Card processing", "treasury": "Treasury",
    "interbank_messaging": "Interbank messaging", "mobile_banking": "Mobile banking",
    "internet_banking": "Internet banking", "privileged_access": "Privileged access",
    "database_audit": "Database audit", "hsm": "Hardware security module",
}  # fmt: skip
# Event: category, action, severity, and the words of the message.
EVENTS: dict[str, tuple[str, str, str, str]] = {
    "payment.created": ("payment", "payment_created", "informational", "Payment entered"),
    "payment.approved": ("payment", "payment_approved", "informational", "Payment approved"),
    "payment.released": ("payment", "payment_released", "informational", "Payment released"),
    "payment.rejected": ("payment", "payment_rejected", "low", "Payment rejected"),
    "payment.reversed": ("payment", "payment_reversed", "low", "Payment reversed"),
    "card.authorized": ("payment", "payment_approved", "informational", "Card payment authorized"),
    "card.declined": ("payment", "payment_rejected", "informational", "Card payment declined"),
    "cash.withdrawn": ("payment", "payment_released", "informational", "Cash withdrawn"),
    "cash.cassette_opened": ("payment", "config_changed", "medium", "Cash cassette opened"),
    "beneficiary.added": ("payment", "beneficiary_changed", "low", "Beneficiary added"),
    "beneficiary.changed": ("payment", "beneficiary_changed", "low", "Beneficiary changed"),
    "limit.changed": ("payment", "limit_changed", "medium", "Limit changed"),
    "account.reactivated": ("payment", "account_reactivated", "low", "Dormant account reactivated"),
    "customer.viewed": ("payment", "customer_record_read", "informational", "Customer record read"),
    "customer.exported": ("payment", "customer_record_read", "medium", "Customer records exported"),
    "batch.closed": ("payment", "batch_closed", "informational", "Batch closed"),
    "day.closed": ("payment", "batch_closed", "informational", "Business day closed"),
    "message.sent": ("payment", "payment_released", "informational", "Payment message sent"),
    "message.received": ("payment", "payment_created", "informational", "Payment message received"),
    "logon": ("authentication", "logon", "informational", "Sign-in"),
    "logoff": ("authentication", "logoff", "informational", "Sign-out"),
    "device.registered": ("identity", "account_changed", "low", "Device registered"),
    "role.changed": ("identity", "group_member_added", "medium", "Role changed"),
    "user.created": ("identity", "account_created", "low", "User created"),
    "user.locked": ("identity", "account_locked", "low", "User locked"),
    "session.started": ("identity", "privilege_use", "low", "Privileged session started"),
    "session.ended": ("identity", "logoff", "informational", "Privileged session ended"),
    "credential.checked_out": ("identity", "privilege_use", "low", "Privileged password taken out"),
    "command.run": ("identity", "process_start", "informational", "Command in a privileged session"),
    "query.run": ("database", "database_query", "informational", "Database statement"),
    "audit.stopped": ("configuration", "logging_disabled", "critical", "Audit logging stopped"),
    "audit.started": ("configuration", "config_changed", "low", "Audit logging started"),
    "parameter.changed": ("configuration", "config_changed", "medium", "Parameter changed"),
    "key.used": ("configuration", "key_used", "informational", "Key used"),
    "key.generated": ("configuration", "key_changed", "medium", "Key made"),
    "key.exported": ("configuration", "key_changed", "high", "Key exported"),
    "key.deleted": ("configuration", "key_changed", "high", "Key deleted"),
    "hsm.tamper": ("threat", "threat_detected", "critical", "Tampering reported"),
    "hsm.authorized_state": ("configuration", "privilege_use", "high", "Authorized state entered"),
}  # fmt: skip
_KEPT = (
    "transaction", "original_transaction", "account", "to_account", "customer", "beneficiary",
    "card", "batch", "sequence", "business_date", "currency", "channel", "branch", "terminal",
    "approver", "initiator", "old_value", "new_value", "records", "first_number", "last_number",
    "exception", "session", "statement_type", "object", "key_id", "reason_code", "response_code",
    "correspondent", "message_type", "maintenance", "role",
)  # fmt: skip
_FAILED = frozenset({"failed", "failure", "declined", "denied", "rejected", "error"})


def _minor(value: Any, currency: str) -> str:
    """The amount in the smallest unit, as whole numbers compare and add up without rounding."""
    try:
        number = Decimal(str(value).replace(",", ""))
    except InvalidOperation:
        return ""
    digits = 0 if currency in ("JPY", "KRW", "VND", "CLP") else (
        3 if currency in ("KWD", "BHD", "OMR", "TND", "JOD") else 2)  # fmt: skip
    if not number.is_finite() or not 0 <= number < 10**15:
        return ""
    return str(int((number * 10**digits).to_integral_value(ROUND_HALF_UP)))


def _person(record: Mapping[str, Any], *names: str) -> str:
    return next((str(record[n]) for n in names if record.get(n)), "")


@register
class BankingParser(Parser):
    name, title = "banking", "Banking events (format of OriSOC)"
    product = "Banking"
    sample = (
        '{"bank_event":"payment.approved","system":"core_banking","time":"2026-12-25T10:15:00Z",'
        '"transaction":"FT26359XK21","initiator":"r.karim","approver":"s.ahmed","amount":250000.00,'
        '"currency":"BDT","to_account":"0011223344","branch":"Motijheel","channel":"branch",'
        '"sequence":4711,"business_date":"2026-12-25","ip":"10.20.1.15"}'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is not None and "bank_event" in record

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None:
            return None
        kind = str(record.get("bank_event", "")).lower()
        category, action, severity, words = EVENTS.get(
            kind, ("payment", "other", "informational", "Banking event")
        )
        system = str(record.get("system", "")).lower()
        initiator = _person(record, "initiator", "maker", "created_by")
        approver = _person(record, "approver", "checker", "approved_by")
        # Who acts in this event. An approval is the act of the approver.
        actor = _person(record, "user", "actor") or (
            approver
            if action in ("payment_approved", "payment_rejected")
            else initiator or approver
        )
        currency = str(record.get("currency", "")).upper()[:3]
        amount = _minor(record.get("amount"), currency) if record.get("amount") is not None else ""
        reference = str(record.get("transaction") or record.get("transaction_ref") or "")
        status = str(record.get("status", "")).lower()
        fields = {k: str(record[k]) for k in _KEPT if record.get(k) not in (None, "", [], {})}
        fields |= {"bank_event": kind, "system": system}
        if reference:
            fields["transaction"] = reference
        if amount:
            fields["amount_minor"] = amount
        if initiator and approver:
            fields["same_person"] = str(initiator.lower() == approver.lower()).lower()
        if actor and reference.startswith("txn_"):
            # Joins two steps of one payment that the same person took.
            fields["person_and_transaction"] = f"{actor.lower()}@{reference}"
        if "records" in fields and not fields["records"].isdigit():
            del fields["records"]
        title = SYSTEMS.get(system, system or "Bank")
        text = f"{words} in {title}" + (f" by {actor}" if actor else "")
        if amount:
            text += f", {record.get('amount')} {currency}".rstrip()
        event = base(env, self, text)
        return {
            **event,
            "timestamp": parse_time(record.get("time") or record.get("timestamp"), env.zone),
            "product": title, "category": category, "action": action,
            "severity": str(record.get("severity") or severity),
            "outcome": "failure" if status in _FAILED or action == "payment_rejected" else "success",
            "event_code": kind, "user": actor, "target_user": _person(record, "target_user", "subject"),
            "host": _person(record, "host", "terminal", "server") or event.get("host", ""),
            "src_ip": record.get("ip") or record.get("src_ip") or "",
            "src_country": record.get("country", ""), "process": record.get("program", ""),
            "fields": fields,
            # A kind that is not in the list is kept, and shows up as a gap of the parser.
            "parse_status": "parsed" if kind in EVENTS and system in SYSTEMS
            and "DATA_TOKEN_KEY" not in reference else "partial",
        }  # fmt: skip


# A request is no decision yet. Only the answer says what the issuer decided.
_MTI = {"0100": "payment.created", "0200": "payment.created", "0110": "card.authorized",
        "0210": "card.authorized", "0120": "card.authorized", "0220": "card.authorized",
        "0400": "payment.reversed", "0410": "payment.reversed", "0420": "payment.reversed",
        "0430": "payment.reversed", "0800": "logon", "0810": "logon"}  # fmt: skip


@register
class CardSwitchParser(Parser):
    """Messages of a card switch as JSON, with the numbers of the data elements (ISO 8583) as keys."""

    name, title = "card_switch", "Card switch messages (ISO 8583 data elements as JSON)"
    product = "Card switch"
    sample = (
        '{"mti":"0210","de2":"4111111111111111","de3":"010000","de4":"000000500000","de7":'
        '"1225101500","de11":"004711","de37":"635910004711","de39":"00","de41":"ATM00017",'
        '"de49":"050","switch":"switch01"}'
    )

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is not None and any(str(k).lower() == "mti" for k in record)

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None:
            return None
        de = {str(k).lower(): str(v) for k, v in record.items() if v is not None}
        mti, code = de.get("mti", ""), de.get("de39", "")
        kind = _MTI.get(mti, "")
        declined = bool(code) and code not in ("00", "000", "10", "11", "85")
        if kind == "card.authorized" and declined:
            kind = "card.declined"
        category, action, severity, words = EVENTS.get(
            kind, ("payment", "other", "informational", "Card message")
        )
        cash = de.get("de3", "")[:2] == "01"
        if cash and kind == "card.authorized":
            words = "Cash withdrawal authorized"
        fields = {
            "bank_event": kind, "system": "payment_switch", "message_type": mti,
            "transaction": de.get("de37", ""), "sequence": de.get("de11", "").lstrip("0"),
            "terminal": de.get("de41", ""), "card": de.get("de2", ""), "response_code": code,
            "amount_minor": de.get("de4", "").lstrip("0"), "currency": de.get("de49", ""),
            "channel": "atm" if cash else "card", "business_date": de.get("business_date", ""),
            "acquirer": de.get("de32", ""),
        }  # fmt: skip
        event = base(env, self, f"{words} at {de.get('de41', 'a terminal')}, answer {code or '-'}")
        return {
            **event, "category": category,
            "timestamp": parse_time(de.get("time"), env.zone)
            or _sent_at(de.get("de7", ""), env.received_at),
            "action": action, "severity": severity, "event_code": mti,
            "outcome": "failure" if declined else "success",
            "host": de.get("switch") or event.get("host", ""), "src_ip": de.get("ip", ""),
            "fields": {k: v for k, v in fields.items() if v},
            "parse_status": "parsed" if kind else "partial",
        }  # fmt: skip


@register
class PaymentMessageParser(Parser):
    """Payment messages in XML by ISO 20022: credit transfers, returns and status reports. The header
    says how many payments a message holds and what they add up to, which is what completeness needs."""

    name, title = "payment_message", "Payment messages (ISO 20022 XML)"
    product = "Interbank messaging"
    sample = (
        '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08"><FIToFICstmrCdtTrf><GrpHdr>'
        "<MsgId>MSG20261225-1</MsgId><CreDtTm>2026-12-25T10:15:00Z</CreDtTm><NbOfTxs>1</NbOfTxs>"
        "</GrpHdr><CdtTrfTxInf><PmtId><EndToEndId>E2E-77</EndToEndId></PmtId>"
        '<IntrBkSttlmAmt Ccy="USD">1500.00</IntrBkSttlmAmt></CdtTrfTxInf></FIToFICstmrCdtTrf></Document>'
    )
    _KINDS = {"FIToFICstmrCdtTrf": "message.sent", "FICdtTrf": "message.sent",
              "CstmrCdtTrfInitn": "payment.created", "PmtRtr": "payment.reversed",
              "FIToFIPmtStsRpt": "message.received", "CstmrPmtStsRpt": "message.received"}  # fmt: skip

    def matches(self, message: str, record: Record | None, env: Envelope) -> bool:
        return record is not None and any(k in record for k in self._KINDS)

    def parse(self, message: str, record: Record | None, env: Envelope) -> Parsed | None:
        if record is None:
            return None
        root = next((k for k in self._KINDS if k in record), "")
        body = record.get(root)
        if not isinstance(body, dict):
            return None
        found = body.get("GrpHdr")
        header: dict[str, Any] = found if isinstance(found, dict) else {}
        kind = self._KINDS[root]
        category, action, severity, words = EVENTS[kind]
        inner = body.get("CdtTrfTxInf") or body.get("TxInf") or body.get("TxInfAndSts") or {}
        first = inner[0] if isinstance(inner, list) and inner else inner
        first = first if isinstance(first, dict) else {}
        named = first.get("PmtId")
        ids: dict[str, Any] = named if isinstance(named, dict) else {}
        amount, currency = _amount(first.get("IntrBkSttlmAmt") or first.get("RtrdIntrBkSttlmAmt"))
        fields = {
            "bank_event": kind, "system": "interbank_messaging", "message_type": root,
            "batch": str(header.get("MsgId", "")), "records": str(header.get("NbOfTxs", "")),
            "transaction": str(ids.get("UETR") or ids.get("TxId") or ids.get("EndToEndId")
                               or first.get("OrgnlEndToEndId") or ""),
            "amount_minor": _minor(amount, currency) if amount else "", "currency": currency,
            "status": str(first.get("TxSts") or header.get("GrpSts") or ""),
        }  # fmt: skip
        refused = fields["status"] == "RJCT"
        event = base(env, self, f"{words} ({root}), {fields['records'] or '?'} payments")
        return {
            **event, "timestamp": parse_time(header.get("CreDtTm"), env.zone), "category": category,
            "action": "payment_rejected" if refused else action, "severity": severity,
            "event_code": root, "outcome": "failure" if refused else "success",
            "fields": {k: v for k, v in fields.items() if v},
        }  # fmt: skip


def _sent_at(text: str, near: datetime) -> datetime | None:
    """Data element 7: month, day and time in UTC, without a year. It is the year that is nearest to
    the time of receipt, so the messages of New Year's Eve are right too."""
    if not re.fullmatch(r"\d{10}", text):
        return None
    found = []
    for year in (near.year - 1, near.year, near.year + 1):
        try:
            found.append(datetime.strptime(f"{year}{text}", "%Y%m%d%H%M%S").replace(tzinfo=UTC))
        except ValueError:
            continue
    return min(found, key=lambda t: abs(t - near), default=None)


def _amount(value: Any) -> tuple[str, str]:
    """XML with an attribute is a small dictionary, and without one a text."""
    if isinstance(value, dict):
        currency = str(value.get("@Ccy") or value.get("Ccy") or "")
        text = next((str(v) for k, v in value.items() if k not in ("@Ccy", "Ccy")), "")
        return text, currency
    return str(value or ""), ""
