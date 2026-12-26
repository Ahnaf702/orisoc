"""The parts of the assistant that need no database: reading, planning, and checking a model."""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from app.ai.soc import router, writer
from app.ai.soc.model import Evidence, Subject
from app.ai.soc.reading import read, read_period
from app.ai.soc.run import TOOLS, Run
from app.ai.soc.service import Toolbox
from app.siem.query import parse_query

NOW = datetime(2026, 12, 24, 15, 30, tzinfo=UTC)
ALERT = UUID("11111111-1111-4111-8111-111111111111")
CASE = UUID("22222222-2222-4222-8222-222222222222")


@pytest.mark.parametrize(
    ("text", "start", "end"),
    [
        ("from the last 24 hours", NOW - timedelta(hours=24), NOW),
        ("in the past two weeks", NOW - timedelta(days=14), NOW),
        ("last hour", NOW - timedelta(hours=1), NOW),
        ("over the last 90 minutes", NOW - timedelta(minutes=90), NOW),
        ("yesterday", datetime(2026, 12, 23, tzinfo=UTC), datetime(2026, 12, 24, tzinfo=UTC)),
        ("today", datetime(2026, 12, 24, tzinfo=UTC), NOW),
        ("last week", datetime(2026, 12, 14, tzinfo=UTC), datetime(2026, 12, 21, tzinfo=UTC)),
        ("last month", datetime(2026, 11, 1, tzinfo=UTC), datetime(2026, 12, 1, tzinfo=UTC)),
        ("since 2026-12-20 08:15", datetime(2026, 12, 20, 8, 15, tzinfo=UTC), NOW),
        ("on 2026-12-20", datetime(2026, 12, 20, tzinfo=UTC), datetime(2026, 12, 21, tzinfo=UTC)),
        ("since Monday", datetime(2026, 12, 21, tzinfo=UTC), NOW),
        ("since last Friday 8:15", datetime(2026, 12, 18, 8, 15, tzinfo=UTC), NOW),
        ("on Tuesday", datetime(2026, 12, 22, tzinfo=UTC), datetime(2026, 12, 23, tzinfo=UTC)),
        ("since yesterday at 22:00", datetime(2026, 12, 23, 22, tzinfo=UTC), NOW),
        ("since 8:00", datetime(2026, 12, 24, 8, tzinfo=UTC), NOW),
        ("since 20 December", datetime(2026, 12, 20, tzinfo=UTC), NOW),
        ("on March 3rd", datetime(2026, 3, 3, tzinfo=UTC), datetime(2026, 3, 4, tzinfo=UTC)),
        ("since 28 Dec", datetime(2025, 12, 28, tzinfo=UTC), NOW),
        ("two days ago", datetime(2026, 12, 22, tzinfo=UTC), datetime(2026, 12, 23, tzinfo=UTC)),
        ("3 hours ago", NOW - timedelta(hours=3), NOW),
        ("between 2026-12-20 and 2026-12-21", datetime(2026, 12, 20, tzinfo=UTC),
         datetime(2026, 12, 22, tzinfo=UTC)),
    ],
)  # fmt: skip
def test_periods(text: str, start: datetime, end: datetime) -> None:
    found, rest = read_period(f"failed logons {text}".lower(), NOW)
    assert found
    assert (found.start, found.end) == (start, end)
    assert rest.split() == ["failed", "logons"]


def test_what_was_not_read_is_said() -> None:
    assert read("failed logons before the holidays", NOW).unread_time
    assert not read("failed logons since Monday", NOW).unread_time
    r = read("failed logons of zoe on web99 and firewalls since Monday", NOW)
    assert router.unknown_names(r) == ["zoe", "web99"]
    r.users, r.hosts = ["zoe"], ["web99.corp.example"]
    assert router.unknown_names(r) == []
    assert router.unknown_names(read("blocked connections from linux by malware", NOW)) == []


def test_every_question_of_the_guide_is_understood() -> None:
    guide = (Path(__file__).resolve().parents[3] / "docs/ASSISTANT_GUIDE.md").read_text()
    questions = [" ".join(q.split()) for q in
                 re.findall(r"(?<!\*)\*([A-Z][^*\n]+(?:\n[^*\n]+)?)\*(?!\*)", guide)]  # fmt: skip
    assert len(questions) >= 20
    subject = Subject(alert_id=ALERT, case_id=CASE,
                      values={"ip": ["203.0.113.45"], "user": ["alice"], "case": ["4"]})  # fmt: skip
    used = set()
    for question in questions:
        if question == "Do we see any of this?":
            question += " 203.0.113.9 hxxp://bad[.]example/a evil.example"
        r = read(question, NOW)
        # The service looks these words up among the names in the logs.
        r.users += [n for n in ("alice",) if n in r.words]
        r.hosts += [n for n in ("dc01", "ws-17", "web01") if n in r.words]
        plan = router.plan(r, subject)
        assert plan, question
        assert plan.calls, question
        assert not r.unread_time, question
        used |= {c.tool for c in plan.calls}
        given = str([c.arguments for c in plan.calls])
        assert all(name in given for name in (*r.users, *r.hosts)), (question, given)
    assert len(used) >= 15, "the guide shows what the assistant can do"


def test_no_period_is_no_guess() -> None:
    assert read_period("failed logons at 99:99 since 2026-13-45", NOW)[0] is None


def test_names_in_a_question() -> None:
    r = read("What did user CORP\\Alice do on server dc01.corp.example from 203.0.113[.]45?", NOW)
    assert (r.users, r.hosts, r.ips, r.domains) == (
        ["alice"], ["dc01.corp.example"], ["203.0.113.45"], [])  # fmt: skip
    r = read("Which users and hosts are affected by CVE-2024-3400 and T1059.001?", NOW)
    assert (r.users, r.hosts, r.cves, r.techniques) == ([], [], ["CVE-2024-3400"], ["T1059.001"])
    assert read("show high or worse alerts", NOW).severities == ["high", "critical"]
    r = read("Is hxxps://bad[.]example/login known?", NOW)
    assert (r.urls, r.domains) == (["https://bad.example/login"], [])


def test_a_search_in_the_search_language_is_kept() -> None:
    r = read('action:logon outcome:failure user:"Bob Smith" in the last 2 days', NOW)
    assert r.query == 'action:logon outcome:failure user:"Bob Smith"'
    assert read("show me host:dc01 severity>=high", NOW).query == "host:dc01 severity>=high"
    assert read("Time: now, what is up?", NOW).query == ""


SUBJECT = Subject(alert_id=ALERT, values={"ip": ["10.0.0.5", "203.0.113.45"], "user": ["bob"]})
IN_CASE = Subject(case_id=CASE, values={"case": ["7"]})


@pytest.mark.parametrize(
    ("question", "subject", "tool", "arguments"),
    [  # the examples of the specification
        ("Show me all suspicious login activities from the last 24 hours.", None,
         "suspicious_logons", {}),
        ("Investigate this alert and identify related events.", SUBJECT, "investigate_alert",
         {"alert": ALERT}),
        ("Determine whether these events indicate possible lateral movement.",
         Subject(alert_ids=[ALERT]), "assess_tactic", {"tactic": "lateral-movement"}),
        ("Generate an attack timeline for this incident.", IN_CASE, "timeline", {"case": 7}),
        ("Identify the affected endpoints and associated users.", IN_CASE, "affected",
         {"case": 7}),
        ("Explain which MITRE ATT&CK techniques are relevant.", IN_CASE, "attack_techniques",
         {"case": 7}),
        ("Summarize this incident and recommend investigation steps.", IN_CASE, "summarize_case",
         {"case": 7}),
        ("Find additional events associated with this malicious IP address.", SUBJECT,
         "check_indicator", {"value": "203.0.113.45"}),
        # and others
        ("Summarize case #12", None, "summarize_case", {"case": 12}),
        ("Which open alerts are critical?", None, "list_alerts", {"severity": ["critical"]}),
        ("What happened on host web01?", None, "timeline", {"host": "web01"}),
        ("Is there any sign of data exfiltration by user bob?", None, "assess_tactic",
         {"tactic": "exfiltration", "user": "bob"}),
        ("What is T1110?", None, "attack_techniques", {"techniques": ["T1110"]}),
        ("Explain the rule ORI-AUTH-001", None, "explain_rule", {"rule": "ORI-AUTH-001"}),
        ("How secure are we?", None, "posture", {}),
        ("Write an executive briefing for the last 7 days", None, "briefing", {}),
        ("Which users are risky?", None, "risky_entities", {"kind": "user"}),
        ("Which assets have critical vulnerabilities?", None, "assess_assets", {}),
        ("Which machines have CVE-2021-44228?", None, "assess_assets", {"cve": "CVE-2021-44228"}),
        ("Hunt for persistence", None, "hunt", {}),
        ("Which log sources are silent?", None, "log_sources", {}),
        ("Show open attack chains", None, "attack_chains", {}),
        ("open cases", None, "list_cases", {"status": "open"}),
        ("Tell me about user alice", None, "investigate_entity", {"kind": "user",
                                                                  "value": "alice"}),
        ("top 10 source IPs by blocked connections", None, "ask_data", {}),
        ("failed logons of user alice", None, "search_events",
         {"query": "action:logon outcome:failure user:alice"}),
        ("new accounts this week", None, "search_events", {"query": "action:account_created"}),
        ("group similar powershell events", None, "group_events", {}),
        ("Where are the blind spots in our ATT&CK coverage?", None, "attack_coverage", {}),
        ("action:logon user:root", None, "search_events", {"query": "action:logon user:root"}),
        ("Report: bad.example, 198.51.100.7 and 198.51.100.8 sent d41d8cd98f00b204e9800998ecf8427e",
         None, "extract_indicators", {}),
    ],
)  # fmt: skip
def test_plans(question: str, subject: Subject | None, tool: str, arguments: Any) -> None:
    plan = router.plan(read(question, NOW), subject or Subject())
    assert plan
    assert [c.tool for c in plan.calls] == [tool]
    call = plan.calls[0]
    assert {k: call.arguments.get(k) for k in arguments} == arguments
    TOOLS[tool].arguments.model_validate(call.arguments)


def test_what_is_missing_is_asked() -> None:
    for question in ("Investigate this alert", "Summarize this incident",
                     "Show events for this malicious IP"):  # fmt: skip
        plan = router.plan(read(question, NOW), Subject())
        assert plan
        assert plan.question
        assert not plan.calls
    assert router.plan(read("Tell me a joke", NOW), Subject()) is None


def test_all_searches_of_the_vocabulary_are_valid() -> None:
    for _, title, query in router.SEARCHES:
        assert title
        parse_query(query)
    for query in router._PRODUCTS.values():
        parse_query(query)


def test_every_tool_is_described_and_needs_a_permission() -> None:
    assert len(TOOLS) >= 24
    for tool in TOOLS.values():
        assert tool.permissions
        assert hasattr(Toolbox, tool.name)
        assert len(tool.description) > 20
        assert not any(word in tool.name for word in ("run_", "execute", "delete", "block"))


# --- what a model may do ---------------------------------------------------------------------


class Model:
    """Returns prepared replies, and keeps what it got."""

    def __init__(self, *replies: Any) -> None:
        self.replies = [r if isinstance(r, str) else json.dumps(r) for r in replies]
        self.sent: list[str] = []

    def complete(
        self, system: str, messages: list[dict[str, str]], *, as_json: bool, max_tokens: int = 0
    ) -> str:
        self.sent.append(messages[0]["content"])
        return self.replies.pop(0)


def a_run() -> Run:
    run = Run(now=NOW)
    ref = run.add(Evidence(
        kind="events", title="Failed logons", text="14 events", count=14, sources=["Windows"],
        query="action:logon", start=NOW, end=NOW,
    ))  # fmt: skip
    run.know("user", "alice")
    run.know("ip", "10.0.0.5", "203.0.113.45")
    run.fact("alice failed 14 times from 10.0.0.5 and 203.0.113.45.", ref)
    return run


def write(model: Model, run: Run, **values: Any) -> writer.Written:
    names = writer.pseudonyms(run.names, is_on=True)
    options = {"with_events": True, "hidden": frozenset(), "may_call": False, **values}
    return writer.write(model, "What happened?", run, list(TOOLS.values()), names, **options)


def test_names_are_hidden_and_come_back() -> None:
    model = Model({"headline": "user_1 failed 14 times.",
                   "facts": [{"text": "user_1 failed from internal_ip_1.", "refs": ["e1"]}]})  # fmt: skip
    written = write(model, a_run())
    assert "alice" not in model.sent[0]
    assert "10.0.0.5" not in model.sent[0]
    assert "203.0.113.45" in model.sent[0], "a public address is needed to judge it"
    assert written.headline == "alice failed 14 times."
    assert written.statements[0].text == "alice failed from 10.0.0.5."


def test_what_the_evidence_does_not_say_is_removed() -> None:
    model = Model({
        "headline": "user_1 failed 14 times.",
        "facts": [
            {"text": "user_1 failed 14 times.", "refs": ["e1"]},
            {"text": "user_1 failed 999 times.", "refs": ["e1"]},
            {"text": "It came from 198.51.100.77.", "refs": ["e1"]},
            {"text": "user_9 was involved.", "refs": ["e1"]},
            {"text": "Nobody noticed.", "refs": []},
            {"text": "Nobody noticed.", "refs": ["e7"]},
        ],
        "hypotheses": [{"text": "This is T1566.", "refs": []}, "The password was guessed."],
        "advice": ["Ask user_1.", "...", "Block 192.0.2.1."],
    })  # fmt: skip
    written = write(model, a_run())
    assert [(s.kind, s.text) for s in written.statements] == [
        ("fact", "alice failed 14 times."), ("hypothesis", "The password was guessed."),
        ("advice", "Ask alice."),
    ]  # fmt: skip
    assert written.removed == 7


def test_repeated_notes_keep_their_evidence() -> None:
    fact = "user_1 failed 14 times from internal_ip_1 and 203.0.113.45."
    written = write(Model({"headline": "It failed.", "facts": [fact]}), a_run())
    assert written.statements[0].refs == ["e1"]


@pytest.mark.parametrize(
    "reply",
    ["I think that", "{", '{"facts": []}', {"headline": "All is well."},
     {"headline": "999 attacks", "facts": [{"text": "It failed.", "refs": ["e1"]}]}],
)  # fmt: skip
def test_an_unusable_reply_is_refused(reply: Any) -> None:
    with pytest.raises(writer.UnusableError):
        write(Model(reply), a_run())


def test_a_model_can_only_call_known_tools_and_not_twice() -> None:
    reply = {"headline": "It failed.", "facts": [{"text": "It failed.", "refs": ["e1"]}],
             "calls": [{"tool": "delete_everything", "args": {}},
                       {"tool": "list_alerts", "args": {"value": "user_1"}}]}  # fmt: skip
    written = write(Model(reply), a_run(), may_call=True)
    assert [(c.tool, c.arguments) for c in written.calls] == [("list_alerts", {"value": "alice"})]
    done = [("list_alerts", {"value": "alice"})]
    written = write(Model(reply), a_run(), may_call=True, done=done)
    assert not written.calls
    assert written.headline == "It failed."
    assert not write(Model(reply), a_run()).calls, "a plan of the rules is complete"


def test_hidden_fields_and_single_events_stay_here() -> None:
    from app.ai.soc.tools import event_ref

    run = a_run()
    row = {"event_id": ALERT, "timestamp": NOW, "source_name": "Windows", "source_type": "windows",
           "action": "process_start", "command_line": "net use /user:x hunter2", "user": "alice",
           "message": "A process started"}  # fmt: skip
    run.evidence[0].events = [event_ref(row)]
    answer = {"headline": "It failed.", "facts": [{"text": "It failed.", "refs": ["e1"]}]}
    for options, seen in (
        ({"with_events": True}, True), ({"with_events": False}, False),
        ({"with_events": True, "hidden": frozenset({"command_line"})}, False),
    ):  # fmt: skip
        model = Model(answer)
        write(model, run, **options)
        assert ("hunter2" in model.sent[0]) is seen
        assert str(ALERT) not in model.sent[0], "a model gets references, not ids"
