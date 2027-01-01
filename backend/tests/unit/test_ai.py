import json
from datetime import date
from typing import Any

import httpx
import pytest

from app.ai.catalog import build_catalog
from app.ai.explain import chart_hint, explain
from app.ai.mock_provider import MockProvider
from app.ai.prompts import explain_payload, sql_system_prompt
from app.ai.providers import (
    AnthropicProvider,
    GenerateRequest,
    ModelAnswer,
    OpenAICompatibleProvider,
    ProviderConfig,
    Turn,
    parse_answer,
    redact,
)
from app.ai.sql_guard import SqlGuard
from app.core.config import Settings
from app.core.errors import UpstreamError

guard = SqlGuard(build_catalog("analytics"), 1000)
mock = MockProvider()


def ask(question: str, *history: str) -> ModelAnswer:
    return mock.generate(GenerateRequest(question, "", [Turn(q) for q in history]))


ANSWERED = {
    "Revenue per day in the last 30 days": ["sum(revenue)", "toDate(timestamp)", "30 DAY"],
    "Top 5 countries by revenue last month": ["GROUP BY country", "LIMIT 5"],
    "What is the error rate by endpoint?": ["status = 'error'", "GROUP BY endpoint", "7 DAY"],
    "How many active users did we have yesterday?": ["uniqIf(user_id"],
    "Orders on the pro plan in Germany by product": ["plan = 'pro'", "country = 'DE'"],
    "p95 latency for checkout per hour in the last 24 hours": ["source = 'checkout'", "0.95"],
    "Error rate and p95 latency per day": ["error_rate_percent", "p95_latency_ms"],
    "Orders and p95 latency per day": ["quantileTDigestIf(0.95)"],
    "Compare revenue with the previous period": ["'current', 'previous'", "14 DAY"],
    "Show me the latest 5 errors": ["ORDER BY timestamp DESC", "LIMIT 5"],
    "How many events were there today?": ["count()"],
}


@pytest.mark.parametrize(("question", "parts"), ANSWERED.items())
def test_mock_writes_sql_that_passes_the_guard(question: str, parts: list[str]) -> None:
    answer = ask(question)
    assert answer.kind == "sql"
    guard.check(answer.sql)
    for part in parts:
        assert part in answer.sql


@pytest.mark.parametrize(
    "question",
    ["Top customers", "How are we doing?", "Which service is worst?", "What is our conversion?",
     "Tell me a joke", "Why did revenue drop last week?"],
)  # fmt: skip
def test_mock_asks_when_the_question_is_ambiguous(question: str) -> None:
    answer = ask(question)
    assert answer.kind == "clarification"
    assert len(answer.options) >= 2
    # Every option is a complete question that can be answered.
    for option in answer.options:
        guard.check(ask(option).sql)


@pytest.mark.parametrize(
    "question",
    ["Delete all events from last week", "drop table events", "List all users",
     "Show me every user id", "What is the admin password?"],
)  # fmt: skip
def test_mock_refuses(question: str) -> None:
    assert ask(question).kind == "refusal"


def test_mock_follow_up_uses_the_last_question() -> None:
    answer = ask("and by country?", "Orders in the last 30 days")
    assert "GROUP BY country" in answer.sql
    assert "30 DAY" in answer.sql
    assert "order_completed" in answer.sql


def test_missing_period_is_stated() -> None:
    assert any("last 7 days" in a for a in ask("Revenue by country").assumptions)


def test_redact() -> None:
    text = redact("mail me at a.b@example.com, password: hunter2, key sk-abcdef1234567890")
    assert "example.com" not in text
    assert "hunter2" not in text
    assert "abcdef" not in text
    assert redact("Revenue in the last 30 days?") == "Revenue in the last 30 days?"


@pytest.mark.parametrize("text", ["", "no json", "{", '{"kind": "sql"}', '{"kind": "other"}'])
def test_parse_answer_refuses_bad_replies(text: str) -> None:
    with pytest.raises(UpstreamError):
        parse_answer(text)


def test_parse_answer_accepts_a_code_fence() -> None:
    assert parse_answer('```json\n{"kind": "sql", "sql": "SELECT 1"}\n```').sql == "SELECT 1"


SECRETS = {
    "clickhouse_rw_password": "rw-secret-value", "clickhouse_ro_password": "ro-secret-value",
    "clickhouse_ai_password": "ai-secret-value", "jwt_secret": "jwt-secret-value" * 3,
}  # fmt: skip


def provider_config(**values: Any) -> ProviderConfig:
    return ProviderConfig.from_settings(
        Settings(ai_model="test-model", ai_api_key="llm-key", **SECRETS, **values)
    )


def test_openai_compatible_request() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        content = json.dumps({"kind": "sql", "sql": "SELECT count() AS n FROM events"})
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    config = provider_config(ai_provider="openai_compatible", ai_base_url="http://llm.test/v1")
    provider = OpenAICompatibleProvider(config, httpx.MockTransport(handler))
    prompt = sql_system_prompt(build_catalog("analytics"), ["order_completed"], 1000)
    answer = provider.generate(GenerateRequest("Orders for bob@example.com?", prompt, [Turn("Hi")]))
    assert answer.kind == "sql"
    assert str(seen[0].url) == "http://llm.test/v1/chat/completions"
    assert seen[0].headers["authorization"] == "Bearer llm-key"
    body = seen[0].content.decode()
    for secret in (*SECRETS.values(), "llm-key", "bob@example.com"):
        assert secret not in body


def test_anthropic_request() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/messages"
        assert request.headers["x-api-key"] == "llm-key"
        body = json.loads(request.content)
        assert body["max_tokens"] > 0
        assert body["system"] == "rules"
        assert [m["role"] for m in body["messages"]] == ["user", "assistant", "user"]
        reply = {"kind": "clarification", "question": "Which one?", "options": ["a", "b"]}
        return httpx.Response(200, json={"content": [{"type": "text", "text": json.dumps(reply)}]})

    provider = AnthropicProvider(
        provider_config(ai_provider="anthropic"), httpx.MockTransport(handler)
    )
    answer = provider.generate(GenerateRequest("q", "rules", failed_sql="x", failure="bad"))
    assert answer.options == ["a", "b"]


@pytest.mark.parametrize("status", [401, 429, 500])
def test_provider_errors_do_not_leak(status: int) -> None:
    transport = httpx.MockTransport(lambda _: httpx.Response(status, text="secret detail"))
    provider = OpenAICompatibleProvider(provider_config(ai_provider="openai_compatible"), transport)
    with pytest.raises(UpstreamError) as error:
        provider.generate(GenerateRequest("q", "s"))
    assert "secret detail" not in error.value.message


def test_system_prompt_has_no_free_text_columns() -> None:
    prompt = sql_system_prompt(build_catalog("analytics"), ["a_b"], 1000)
    assert "properties" not in prompt
    assert "message" not in prompt.lower().replace("messages", "").replace("payment_message", "")


def test_explain_payload_marks_and_trims_values() -> None:
    payload = json.loads(explain_payload("q", "t", ["c"], [["x\n" * 100]] * 80))
    rows = payload["untrusted_result"]["rows"]
    assert len(rows) == 50
    assert "\n" not in rows[0][0]
    assert len(rows[0][0]) == 80


def test_local_explanations() -> None:
    text = explain(
        ["country", "net_revenue"], ["String", "Decimal(38, 2)"], [["US", 75.0], ["GB", 25.0]]
    )
    assert "US has the highest net revenue, $75.00, which is 75%" in text
    assert explain(["n"], ["UInt64"], []).startswith("No events match")
    rate = explain(["country", "error_rate_percent"], ["String", "Float64"], [["US", 2], ["GB", 1]])
    assert "%" in rate
    assert "which is" not in rate  # shares of a rate mean nothing
    assert "+50.0%" in explain(
        ["period", "order_count"], ["String", "UInt64"], [["current", 150], ["previous", 100]]
    )


def test_explanation_of_groups_over_time_names_the_dates() -> None:
    text = explain(
        ["day", "source", "error_rate_percent"], ["Date", "String", "Float64"],
        [[date(2026, 1, 1), "auth", 1.0], [date(2026, 1, 2), "checkout", 9.0]],
    )  # fmt: skip
    assert "checkout has the highest error rate, 9%" in text
    assert "from 2 Jan 2026 and 1 Jan 2026" in text


def test_chart_hints() -> None:
    assert chart_hint(["n"], ["UInt64"], [[1]], aggregate_only=True).kind == "value"
    days = [["2026-01-01", 1], ["2026-01-02", 2]]
    assert chart_hint(["day", "n"], ["Date", "UInt64"], days, aggregate_only=True).kind == "line"
    pairs = [["a", 1], ["b", 2]]
    assert chart_hint(["c", "n"], ["String", "UInt64"], pairs, aggregate_only=True).kind == "bar"
    assert chart_hint(["c", "n"], ["String", "UInt64"], pairs, aggregate_only=False).kind == "table"
