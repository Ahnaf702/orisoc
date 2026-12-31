"""What a hosted model may see. Every name and secret here is invented."""

import json

import pytest

from app.ai.privacy import KEPT, Outbound, OutboundFilter

DIRECTORY = {
    "account": ["n.karim", "svc-backup", "admin"],
    "person": ["Nadia Karim", "Project Falcon"],
    "computer": ["fin-db-01", "dc01"],
    "domain": ["corp.example"],
}


@pytest.fixture
def outbound() -> OutboundFilter:
    return OutboundFilter(lambda: DIRECTORY)


SECRETS = (
    "n.karim",
    "nadia",
    "karim",
    "fin-db-01",
    "10.20.30.40",
    "corp.example",
    "falcon",
    "o.haque",
    "olivia",
)


def leaks(text: str) -> list[str]:
    return [s for s in SECRETS if s in text.lower()]


@pytest.mark.parametrize(
    "text",
    [
        "Why did Nadia Karim sign in to FIN-DB-01 last night?",
        "failed password for invalid user o.haque from 10.20.30.40",
        r"C:\Users\o.haque\AppData\run.exe was started by CORP\n.karim",
        r"copied to \\fin-db-01\share\x.zip",
        "user=o.haque, hostname: fin-db-01.corp.example",
        "Dear Olivia Haque, please look at Project Falcon",
        "multi\nline\nUser: o.haque\nlogged on\n",
        json.dumps(
            {
                "a": [{"b": {"c": "session opened for user o.haque"}}],
                "t": json.dumps({"user": "n.karim"}),
            }
        ),
    ],
)
def test_names_in_free_text_leave_only_as_stand_ins(outbound: OutboundFilter, text: str) -> None:
    used = Outbound()
    sent = outbound.hide(text, used, free_text=True)
    assert leaks(sent) == []
    assert "_x1" in sent


def test_the_answer_gets_the_names_back(outbound: OutboundFilter) -> None:
    used = Outbound()
    sent = outbound.hide(r"CORP\n.karim used fin-db-01 and dc01", used, free_text=True)
    assert used.restore(sent) == r"CORP\n.karim used fin-db-01 and dc01"
    # One name has one stand-in in a whole request, whatever its case.
    assert outbound.hide("FIN-DB-01", used, free_text=True) == used.forward["fin-db-01"]


def test_free_text_stays_inside_unless_it_is_shared(outbound: OutboundFilter) -> None:
    text = "Evidence follows. " + json.dumps(
        {
            "tools": [{"name": "search", "description": "Search events"}],
            "events": [
                {
                    "action": "logon",
                    "message": "the merger with Blue is off",
                    "command_line": "x --note secret plan",
                }
            ],
            "table": [["user", "message"], ["n.karim", "call me"]],
            "nested": json.dumps({"raw": "whatever somebody wrote"}),
        }
    )
    sent = outbound.hide(text, Outbound(), free_text=False)
    for inside in ("merger", "secret plan", "call me", "somebody wrote"):
        assert inside not in sent
    assert KEPT in sent
    assert "Search events" in sent
    assert '"action": "logon"' in sent
    assert "merger" in outbound.hide(text, Outbound(), free_text=True)
    # A cut answer is not valid JSON any more.
    assert "merger" not in outbound.hide(
        '{"message": "the merger", "user": "x', Outbound(), free_text=False
    )


def test_public_addresses_and_ordinary_words_stay(outbound: OutboundFilter) -> None:
    text = (
        "The admin account failed 12 times from 203.0.113.9 at 09:14:03 to a server, version 10.2.1"
    )
    assert outbound.hide(text, Outbound(), free_text=True) == text


def test_numbers_of_people_are_hidden(outbound: OutboundFilter) -> None:
    sent = outbound.hide(
        "Call +880 1711 123456 or pay DE89 3704 0044 0532 0130 00, card reader 00:1b:44:11:3a:b7",
        Outbound(),
        free_text=True,
    )
    for number in ("1711", "0532", "44:11"):
        assert number not in sent
