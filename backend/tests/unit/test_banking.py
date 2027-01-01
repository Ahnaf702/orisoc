"""Events of payment systems: what is removed, what becomes a token, and how kinds are read."""

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from uuid import UUID

import pytest
from pydantic import SecretStr, ValidationError

from app.siem.completeness import Claim, CompletenessPlan, judge
from app.siem.parsers.banking import EVENTS, _sent_at
from app.siem.pipeline import Incoming, Pipeline, Source, split_body
from app.siem.protect import NO_KEY, Protector, is_card_number
from app.siem.schema import ACTIONS, CATEGORIES, COLUMNS
from app.siem.travel import Place, SignIn, impossible

NOW = datetime(2026, 12, 31, 23, 59, tzinfo=UTC)
KEY = SecretStr("token-key-token-key-token-key-1234")


def store(text: str, scope: str = "a", **options: bool) -> dict[str, object]:
    pipeline = Pipeline("test", protector=Protector(KEY, scope, **options))
    item = Incoming(split_body(text.encode())[0], NOW, "192.0.2.1", Source("Core", "auto", "UTC"))
    return dict(zip(COLUMNS, pipeline.process([item], UUID(int=1)).rows[0], strict=True))


def event(**values: object) -> str:
    return json.dumps({"bank_event": "payment.created", "system": "core_banking",
                       "time": "2026-12-31T23:58:00Z", **values})  # fmt: skip


def test_every_kind_gives_a_known_category_and_action() -> None:
    for kind, (category, action, _, words) in EVENTS.items():
        assert category in CATEGORIES, kind
        assert action in ACTIONS, kind
        assert words


@pytest.mark.parametrize(
    "secret", ["pin", "PIN_Block", "cvv2", "track2", "key-value", "password", "de52"]
)
def test_secrets_are_stored_nowhere(secret: str) -> None:
    row = store(event(**{secret: "93817264"}, transaction="FT1", initiator="maker"))
    assert "93817264" not in str(row)
    nested = store(event(details={"inner": [{secret: "93817264"}]}))
    assert "93817264" not in str(nested)


def test_references_become_tokens_that_still_join() -> None:
    first = store(
        event(transaction="FT26359XK21", customer_name="Rahim Uddin", to_account="0011223344")
    )
    second = store(event(transaction="ft26359xk21", bank_event="payment.approved"))
    for value in ("FT26359XK21", "Rahim", "0011223344"):
        assert value.lower() not in str(first).lower()
    assert first["fields"]["transaction"] == second["fields"]["transaction"]  # type: ignore[index]
    other = store(event(transaction="FT26359XK21"), scope="b")
    assert first["fields"]["transaction"] != other["fields"]["transaction"], (
        "each tenant has its own"
    )  # type: ignore[index]


def test_without_a_key_references_are_removed_and_the_event_says_so() -> None:
    pipeline = Pipeline("test", protector=Protector())
    item = Incoming(event(transaction="FT1"), NOW, "", Source("Core", "auto", "UTC"))
    row = dict(zip(COLUMNS, pipeline.process([item], UUID(int=1)).rows[0], strict=True))
    assert row["fields"]["transaction"] == NO_KEY
    assert "FT1" not in row["raw"]
    assert row["parse_status"] == "partial"


def test_a_broken_payment_record_keeps_nothing() -> None:
    row = store('{"bank_event":"payment.created","card":"4111111111111111", "pin":"1234"')
    assert "4111111111111111" not in str(row)
    assert "1234" not in str(row["raw"])


def test_card_numbers_in_other_logs_only_when_asked() -> None:
    line = '{"time":"2026-12-31T23:58:00Z","message":"card 4111 1111 1111 1111 order 1234567890123456"}'
    assert "4111 1111 1111 1111" in str(store(line))
    row = str(store(line, cards_everywhere=True))
    assert "4111 1111 1111 1111" not in row
    assert "1234567890123456" in row, "a number that is no card number stays"
    assert is_card_number("4111111111111111")
    assert not is_card_number("0000000000000000")


def test_amounts_persons_and_steps() -> None:
    row = store(event(bank_event="payment.approved", transaction="FT1", amount="1250.5", currency="BDT",
                      initiator="Maker1", approver="maker1"))  # fmt: skip
    fields = row["fields"]
    assert fields["amount_minor"] == "125050"  # type: ignore[index]
    assert fields["same_person"] == "true"  # type: ignore[index]
    assert str(fields["person_and_transaction"]).startswith("maker1@txn_")  # type: ignore[index]
    exact = store(event(amount="999999999999999.99", currency="BDT"))["fields"]
    assert exact["amount_minor"] == "99999999999999999", "no rounding"  # type: ignore[index]
    yen = store(event(amount="1250", currency="JPY"))
    assert yen["fields"]["amount_minor"] == "1250", "no smaller unit"  # type: ignore[index]


@pytest.mark.parametrize(
    ("mti", "code", "action"),
    [("0200", "", "payment_created"), ("0210", "00", "payment_approved"),
     ("0210", "51", "payment_rejected"), ("0420", "", "payment_reversed")],
)  # fmt: skip
def test_a_request_is_no_decision(mti: str, code: str, action: str) -> None:
    row = store(json.dumps({"mti": mti, "de2": "4111111111111111", "de39": code, "de41": "ATM1"}))
    assert row["action"] == action
    assert "411111111111" not in str(row)
    assert str(row["fields"]["card"]).endswith("_1111")  # type: ignore[index]


def test_the_year_of_a_card_message() -> None:
    assert _sent_at("0101000100", NOW) == datetime(2027, 1, 1, 0, 1, tzinfo=UTC)
    assert _sent_at("1231235800", NOW) == datetime(2026, 12, 31, 23, 58, tzinfo=UTC)
    assert _sent_at("0229120000", NOW) is None, "there is no such day near"
    assert _sent_at("99", NOW) is None


def test_a_payment_message_keeps_no_names() -> None:
    text = (
        '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08"><FIToFICstmrCdtTrf><GrpHdr>'
        "<MsgId>M1</MsgId><CreDtTm>2026-12-31T10:00:00Z</CreDtTm><NbOfTxs>2</NbOfTxs></GrpHdr>"
        "<CdtTrfTxInf><PmtId><EndToEndId>E2E-77</EndToEndId></PmtId><Dbtr><Nm>Karim Ltd</Nm></Dbtr>"
        "<DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct>"
        "<RmtInf><Ustrd>Invoice of Mr X</Ustrd></RmtInf></CdtTrfTxInf></FIToFICstmrCdtTrf></Document>"
    )
    row = store(text)
    for value in ("Karim", "DE8937", "Invoice", "E2E-77"):
        assert value not in str(row)
    assert row["fields"]["records"] == "2"  # type: ignore[index]


# --- completeness --------------------------------------------------------------------------------


def figures(**changes: object) -> dict[str, object]:
    return {"missing": 0, "records": 100, "amount_minor": Decimal(5000), **changes}


CLAIM = Claim(source="Core", business_date=NOW.date(), records=100, amount_minor=Decimal(5000))


@pytest.mark.parametrize(
    ("found", "claim", "is_over", "expected"),
    [
        ({}, CLAIM, True, "complete"),
        ({"missing": 3}, CLAIM, False, "open"),
        ({"missing": 3}, CLAIM, True, "mismatch"),
        ({"records": 99}, CLAIM, True, "mismatch"),
        ({"amount_minor": Decimal(4999)}, CLAIM, True, "mismatch"),
        ({}, None, False, "open"),
        ({}, None, True, "no_claim"),  # never "complete" without a statement
    ],
)
def test_when_a_day_is_complete(
    found: dict[str, object], claim: Claim | None, is_over: bool, expected: str
) -> None:
    status, wrong = judge(figures(**found), claim, CompletenessPlan(), is_over=is_over)
    assert status == expected
    assert bool(wrong) == (expected != "complete")


def test_plans_check_their_values() -> None:
    nothing = CompletenessPlan(has_sequence=False, has_statement=False)
    assert judge(figures(), None, nothing, is_over=True)[0] == "no_claim"
    with pytest.raises(ValidationError, match="time zone"):
        CompletenessPlan(timezone="Mars/North")
    with pytest.raises(ValidationError, match="fields"):
        CompletenessPlan(mandatory=["transaction"])


# --- travel --------------------------------------------------------------------------------------

DHAKA = Place(network="203.0.113.0/24", city="Dhaka", latitude=23.8, longitude=90.4, accuracy_km=50)
LONDON = Place(
    network="198.51.100.0/24", city="London", latitude=51.5, longitude=-0.1, accuracy_km=50
)
NEAR = Place(network="192.0.2.0/24", city="Gazipur", latitude=24.0, longitude=90.4, accuracy_km=50)


@pytest.mark.parametrize(
    ("place", "minutes", "kind"),
    [
        (LONDON, 5, "simultaneous"),
        (LONDON, 120, "travel"),
        (LONDON, 11 * 60, None),
        (NEAR, 1, None),
    ],
)
def test_impossible_travel(place: Place, minutes: int, kind: str | None) -> None:
    found = impossible(
        SignIn(NOW, "a", DHAKA), SignIn(NOW + timedelta(minutes=minutes), "b", place)
    )
    assert (found[0] if found else None) == kind


def test_places_check_their_values() -> None:
    with pytest.raises(ValidationError, match="both"):
        Place(network="192.0.2.0/24", latitude=1.0)
    with pytest.raises(ValidationError, match="role"):
        Place(network="192.0.2.0/24")
    with pytest.raises(ValidationError):
        Place(network="not a network", role="vpn")
