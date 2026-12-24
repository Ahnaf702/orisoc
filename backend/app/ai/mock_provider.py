"""A rule-based stand-in for a language model, for local work, demos and tests.

It reads metrics, dimensions, periods and filters from English questions and writes real
SQL, which then goes through the same guard and database account as any model's SQL.
"""

import re
from dataclasses import dataclass, field, replace

from app.ai.providers import GenerateRequest, ModelAnswer


@dataclass(frozen=True)
class MockMetric:
    alias: str
    label: str
    sql: str
    where: str = ""
    note: str = ""


_API = "event_name = 'api_request'"
METRICS: dict[str, MockMetric] = {
    "revenue": MockMetric("net_revenue", "Net revenue", "sum(revenue)",
                          note="Revenue is net: refunds are subtracted."),
    "orders": MockMetric("order_count", "Orders", "countIf(event_name = 'order_completed')"),
    "average_order": MockMetric("average_order_revenue", "Average order value",
                                "round(avg(revenue), 2)", "event_name = 'order_completed'"),
    "refunds": MockMetric("refund_count", "Refunds", "countIf(event_name = 'order_refunded')"),
    "signups": MockMetric("signup_count", "Sign-ups", "countIf(event_name = 'signup_completed')"),
    "subscriptions": MockMetric("subscription_count", "New subscriptions",
                                "countIf(event_name = 'subscription_started')"),
    "page_views": MockMetric("page_view_count", "Page views",
                             "countIf(event_name = 'page_viewed')"),
    "active_users": MockMetric("active_user_count", "Active users",
                               "uniqIf(user_id, user_id != '')",
                               note="An active user has at least one event of any type."),
    "sessions": MockMetric("session_count", "Sessions", "uniqIf(session_id, session_id != '')"),
    "error_rate": MockMetric("error_rate_percent", "API error rate",
                             "round(100 * countIf(status = 'error') / count(), 2)", _API,
                             "Error rate counts API requests only."),
    "errors": MockMetric("error_count", "Errors", "countIf(status = 'error')",
                         note="Errors are all events with status 'error', not only API requests."),
    "p95_latency": MockMetric("p95_latency_ms", "p95 API latency",
                              "round(quantileTDigest(0.95)(duration_ms), 1)", _API),
    "p50_latency": MockMetric("median_latency_ms", "Median API latency",
                              "round(quantileTDigest(0.5)(duration_ms), 1)", _API),
    "avg_latency": MockMetric("average_latency_ms", "Average API latency",
                              "round(avg(duration_ms), 1)", _API),
    "requests": MockMetric("request_count", "API requests",
                           "countIf(event_name = 'api_request')"),
    "events": MockMetric("event_count", "Events", "count()"),
}  # fmt: skip

# First match wins, and matched text is removed, so "error rate" is not also "errors".
_METRIC_WORDS: tuple[tuple[str, str], ...] = (
    (r"error rates?|failure rates?|percentage of (?:failed|errors)", "error_rate"),
    (r"average order(?: value| size)?|\baov\b", "average_order"),
    (r"(?:median|p50|typical) (?:api )?(?:latency|response times?|duration)", "p50_latency"),
    (r"(?:average|mean|avg) (?:api )?(?:latency|response times?|duration)", "avg_latency"),
    (
        r"(?:p95|95th percentile)(?: of)?(?: api)?(?: latency| response times?| duration)?",
        "p95_latency",
    ),
    (r"latency|response times?|slowest|slow\b|fastest", "p95_latency"),
    (r"page ?views?", "page_views"),
    (
        r"active users?|unique users?|how many users|number of users|\bdau\b|\bwau\b|\bmau\b",
        "active_users",
    ),
    (r"sign[- ]?ups?|registrations?|new users?", "signups"),
    (r"subscriptions?", "subscriptions"),
    (r"refunds?", "refunds"),
    (r"revenue|sales|income|earn(?:ed|ings)?|turnover", "revenue"),
    (r"orders?|purchases?", "orders"),
    (r"sessions?", "sessions"),
    (r"errors?|failures?|failed", "errors"),
    (r"api (?:requests?|calls?|traffic)|requests?", "requests"),
    (r"events?|activity|traffic", "events"),
)

_DIMENSIONS: tuple[tuple[str, str], ...] = (
    (r"countr(?:y|ies)|regions?|markets?", "country"),
    (r"platforms?|devices?", "platform"),
    (r"plans?|tiers?", "plan"),
    (r"products?", "product"),
    (r"services?|sources?", "source"),
    (r"endpoints?|paths?|routes?", "endpoint"),
    (r"event types?|event names?|event|(?<=which )events|(?<=what )events", "event_name"),
    (r"customers?|accounts?|compan(?:y|ies)", "account_id"),
    (r"status codes?", "status_code"),
    (r"environments?", "environment"),
)

_VALUES: tuple[tuple[str, str, str], ...] = (
    (r"united states|\busa?\b(?=$|[\s,.?!])|\bamerica\b", "country", "US"),
    (r"united kingdom|\buk\b|\bbritain\b", "country", "GB"),
    (r"\bgermany\b", "country", "DE"), (r"\bindia\b", "country", "IN"),
    (r"\bbrazil\b", "country", "BR"), (r"\bbangladesh\b", "country", "BD"),
    (r"\bjapan\b", "country", "JP"), (r"\baustralia\b", "country", "AU"),
    (r"\bfrance\b", "country", "FR"), (r"\bcanada\b", "country", "CA"),
    (r"\bios\b|\biphone\b", "platform", "ios"), (r"\bandroid\b", "platform", "android"),
    (r"\bweb\b", "platform", "web"),
    (r"\bfree (?:plan|tier|users?|accounts?)\b", "plan", "free"),
    (r"\bstarter\b", "plan", "starter"), (r"\bpro\b", "plan", "pro"),
    (r"\benterprise\b", "plan", "enterprise"),
    (r"\bcheckout\b", "source", "checkout"), (r"\bauth(?: service)?\b", "source", "auth"),
    (r"\bapi[- ]gateway\b", "source", "api-gateway"), (r"\bworker\b", "source", "worker"),
    (r"\binsights\b", "product", "Insights"), (r"\bautomation\b", "product", "Automation"),
    (r"\bstorage\b", "product", "Storage"), (r"\bsupport product\b", "product", "Support"),
    (r"\bstaging\b", "environment", "staging"),
)  # fmt: skip

_WRITE = re.compile(
    r"\b(?:delete|drop|truncate|alter|insert|update|remove|erase|wipe|create|grant)\s+"
    r"(?:(?:all|the|every|my|our|these|into|of|old|new|a)\s+)*"
    r"(?:tables?|databases?|data|events?|rows?|records?|users?|orders?|everything|access|views?)\b"
)
_PERSONAL = re.compile(
    r"\b(passwords?|credentials?|api keys?|secrets?|tokens?)\b|"
    r"\b(list|show|give|export|who are)\b.*\b(user ids?|user_ids?|emails?|each user|every user|"
    r"individual users?|all (?:the )?users)\b"
)
_VAGUE = re.compile(
    r"\b(performance|performing|doing|health|healthy|trend|trends|trending|growth|growing|usage|"
    r"best|worst|top|overview|summary|good|bad|better|worse|popular|engagement|numbers)\b"
)
_NUMBER_WORDS = {"one": 1, "two": 2, "three": 3, "five": 5, "ten": 10}


@dataclass(frozen=True)
class Period:
    label: str
    start: str
    end: str = ""
    previous_start: str = ""


@dataclass(frozen=True)
class Slots:
    metrics: tuple[str, ...] = ()
    dimensions: tuple[str, ...] = ()
    filters: tuple[tuple[str, str], ...] = ()
    period: Period | None = None
    grain: str = ""
    top: int | None = None
    ascending: bool = False
    compare: bool = False
    raw: bool = False
    leftovers: str = field(default="", compare=False)


def _period(text: str) -> tuple[Period | None, str]:
    match = re.search(
        r"\b(?:last|past|previous)\s+(\d{1,4}|one|two|three|five|ten)\s*"
        r"(minute|hour|day|week|month)s?\b",
        text,
    )
    if match:
        amount = _NUMBER_WORDS.get(match[1]) or int(match[1])
        unit = match[2]
        return (
            Period(
                f"the last {amount} {unit}{'s' if amount != 1 else ''}",
                f"now() - INTERVAL {amount} {unit.upper()}",
                previous_start=f"now() - INTERVAL {amount * 2} {unit.upper()}",
            ),
            text.replace(match[0], " "),
        )
    day = "toStartOfDay(now())"
    week, month = "toStartOfWeek(now(), 1)", "toStartOfMonth(now())"
    fixed = (
        (r"\btoday\b", Period("today", day, "", f"{day} - INTERVAL 1 DAY")),
        (r"\byesterday\b", Period("yesterday", f"{day} - INTERVAL 1 DAY", day,
                                  f"{day} - INTERVAL 2 DAY")),
        (r"\bthis week\b", Period("this week", week, "", f"{week} - INTERVAL 1 WEEK")),
        (r"\blast week\b", Period("last week", f"{week} - INTERVAL 1 WEEK", week,
                                  f"{week} - INTERVAL 2 WEEK")),
        (r"\bthis month\b", Period("this month", month, "", f"{month} - INTERVAL 1 MONTH")),
        (r"\blast month\b", Period("last month", f"{month} - INTERVAL 1 MONTH", month,
                                   f"{month} - INTERVAL 2 MONTH")),
        (r"\b(?:last|past) (?:24 hours|day)\b",
         Period("the last 24 hours", "now() - INTERVAL 24 HOUR", "",
                "now() - INTERVAL 48 HOUR")),
        (r"\b(?:last|past) hour\b",
         Period("the last hour", "now() - INTERVAL 1 HOUR", "", "now() - INTERVAL 2 HOUR")),
    )  # fmt: skip
    for pattern, period in fixed:
        if re.search(pattern, text):
            return period, re.sub(pattern, " ", text)
    return None, text


def _grain(text: str) -> tuple[str, str]:
    for pattern, grain in (
        (r"\b(?:per|by|each|every) minute\b", "minute"),
        (r"\bhourly\b|\b(?:per|by|each|every) hour\b", "hour"),
        (r"\bdaily\b|\b(?:per|by|each|every) day\b", "day"),
        (r"\bweekly\b|\b(?:per|by|each|every) week\b", "week"),
        (r"\bmonthly\b|\b(?:per|by|each|every) month\b", "month"),
        (r"\bover time\b", "auto"),
    ):
        if re.search(pattern, text):
            return grain, re.sub(pattern, " ", text)
    return "", text


def parse(question: str) -> Slots:
    text = " " + re.sub(r"\s+", " ", question.lower().replace("\u2019", "'")).strip(" ?.!") + " "
    compare = bool(
        re.search(r"\bcompared? (?:to|with)\b|\bvs\.?\b|\bversus\b|\bprevious period\b|"
                  r"\bchanged?\b|\bperiod over period\b", text)
    )  # fmt: skip
    text = re.sub(r"\b(?:the )?(?:previous|prior) period\b", " ", text)
    period, text = _period(text)
    grain, text = _grain(text)

    top: int | None = None
    if match := re.search(r"\b(?:top|bottom|worst|best) (\d{1,3})\b", text):
        top = max(1, int(match[1]))
    ascending = bool(re.search(r"\b(?:bottom|lowest|least|fewest|fastest)\b", text))
    raw = bool(
        re.search(
            r"\b(?:latest|recent|last|newest) (?:\d+ )?(?:api )?"
            r"(?:events|errors|requests|orders)\b",
            text,
        )
    )
    if raw and (match := re.search(r"\b(?:latest|recent|last|newest) (\d{1,3})\b", text)):
        top = max(1, int(match[1]))

    # Filters come before dimensions, so "pro plan" filters and "by plan" groups.
    filters: dict[str, str] = {}
    for pattern, column, value in _VALUES:
        if column not in filters and re.search(pattern, text):
            filters[column] = value
            text = re.sub(pattern + r"(?: (?:plan|tier|service|users?|platform))?", " ", text)

    dimensions: list[str] = []
    for pattern, column in _DIMENSIONS:
        grouped = rf"\b(?:by|per|each|every|across|which|what|top|top \d+|bottom \d+|and)" \
                  rf"(?: of)?(?: the)?(?: our)? (?:{pattern})\b"  # fmt: skip
        if found := re.search(grouped, text):
            if column == "event_name" and re.search(r"how many|number of|count", text):
                continue
            dimensions.append(column)
            text = text.replace(found[0], " ", 1)

    metrics: list[str] = []
    for pattern, name in _METRIC_WORDS:
        if re.search(rf"\b(?:{pattern})", text):
            metrics.append(name)
            text = re.sub(rf"\b(?:{pattern})", " ", text)
    return Slots(
        metrics=tuple(metrics[:4]), dimensions=tuple(dimensions[:2]),
        filters=tuple(filters.items()), period=period, grain=grain, top=top, ascending=ascending,
        compare=compare, raw=raw, leftovers=text,
    )  # fmt: skip


def _merge(previous: Slots, current: Slots) -> Slots:
    """Fill what a follow-up such as "and by country?" leaves out."""
    return replace(
        current,
        metrics=current.metrics or previous.metrics,
        dimensions=current.dimensions or (() if current.grain else previous.dimensions),
        filters=tuple({**dict(previous.filters), **dict(current.filters)}.items()),
        period=current.period or previous.period,
        grain=current.grain or ("" if current.dimensions else previous.grain),
        top=current.top or previous.top,
        compare=current.compare,
    )


def _clarify(question: str, *options: str) -> ModelAnswer:
    return ModelAnswer(kind="clarification", question=question, options=list(options))


class MockProvider:
    name = "mock"
    model = "rule-based"
    is_external = False

    def explain(self, system_prompt: str, payload: str) -> str:
        raise NotImplementedError("The mock provider uses the built-in explanations.")

    def generate(self, request: GenerateRequest) -> ModelAnswer:
        text = request.question.lower()
        if _WRITE.search(text):
            return ModelAnswer(
                kind="refusal", reason="I can only read data. I cannot change or delete it."
            )
        if _PERSONAL.search(text):
            return ModelAnswer(
                kind="refusal",
                reason="I can count users, but I do not list individual people or any secrets.",
            )
        slots = parse(request.question)
        if not slots.metrics and request.history and not _VAGUE.search(slots.leftovers):
            for turn in reversed(request.history):
                earlier = parse(turn.question)
                if earlier.metrics:
                    slots = _merge(earlier, slots)
                    break
        if answer := self._needs_clarification(text, slots):
            return answer
        if slots.raw and slots.metrics:
            return self._recent(slots)
        return self._aggregate(slots)

    @staticmethod
    def _needs_clarification(text: str, slots: Slots) -> ModelAnswer | None:
        when = slots.period.label if slots.period else "the last 30 days"
        if re.search(r"\bwhy\b", text):
            subject = METRICS[slots.metrics[0]].label if slots.metrics else "Net revenue"
            return _clarify(
                "I can show what changed, but not prove a cause. What should I look at first?",
                f"{subject} per day in {when}", f"{subject} by country in {when}",
                "Error rate by service in the last 7 days",
            )  # fmt: skip
        if re.search(r"\bconversion\b|\bretention\b|\bchurn\b", text):
            return _clarify(
                "That measure has several definitions, and I have none on file. "
                "Which of these would help?",
                f"Page views and sign-ups per week in {when}",
                f"Sign-ups and subscriptions per week in {when}",
                f"Active users per week in {when}",
            )
        if slots.metrics:
            return None
        if slots.dimensions:
            name = {"account_id": "customers", "event_name": "event types",
                    "country": "countries", "product": "products",
                    "source": "services", "endpoint": "endpoints", "platform": "platforms",
                    "plan": "plans"}.get(slots.dimensions[0], "groups")  # fmt: skip
            count = slots.top or 10
            if slots.dimensions[0] in ("source", "endpoint"):
                return _clarify(
                    f"How should I rank the {name}?",
                    f"Top {count} {name} by error rate in {when}",
                    f"Top {count} {name} by p95 latency in {when}",
                    f"Top {count} {name} by requests in {when}",
                )
            return _clarify(
                f"How should I rank the {name}?",
                f"Top {count} {name} by revenue in {when}",
                f"Top {count} {name} by orders in {when}",
                f"Top {count} {name} by events in {when}",
            )
        if _VAGUE.search(text):
            return _clarify(
                "That could mean business results or system health. Which one do you want?",
                f"Revenue and orders per day in {when}", f"Active users per day in {when}",
                f"Error rate and p95 latency per day in {when}",
            )  # fmt: skip
        return _clarify(
            "I can answer questions about revenue, orders, users, sign-ups, errors and API "
            "latency. What would you like to know?",
            "Revenue per day in the last 30 days", "Top 5 countries by revenue in the last 30 days",
            "Error rate by endpoint in the last 7 days",
        )  # fmt: skip

    @staticmethod
    def _where(slots: Slots, period: Period, *extra: str) -> str:
        clauses = [f"timestamp >= {period.start}"]
        if period.end:
            clauses.append(f"timestamp < {period.end}")
        clauses += [f"{column} = '{value}'" for column, value in slots.filters]
        clauses += [e for e in extra if e]
        return " AND ".join(clauses)

    @staticmethod
    def _resolve_period(slots: Slots) -> tuple[Period, list[str]]:
        if slots.period:
            return slots.period, []
        period = Period("the last 7 days", "now() - INTERVAL 7 DAY", "",
                        "now() - INTERVAL 14 DAY")  # fmt: skip
        return period, ["You did not give a period, so I used the last 7 days."]

    def _recent(self, slots: Slots) -> ModelAnswer:
        period, assumptions = self._resolve_period(slots)
        metric = slots.metrics[0]
        condition = {
            "errors": "status = 'error'", "requests": _API,
            "orders": "event_name = 'order_completed'",
        }.get(metric, "")  # fmt: skip
        columns = "timestamp, event_name, source, endpoint, status_code, duration_ms, country"
        if metric == "orders":
            columns = "timestamp, account_id, product, plan, country, revenue"
        limit = min(slots.top or 20, 100)
        return ModelAnswer(
            kind="sql",
            sql=f"SELECT {columns} FROM events WHERE {self._where(slots, period, condition)} "
            f"ORDER BY timestamp DESC LIMIT {limit}",
            title=f"Latest {METRICS[metric].label.lower()}{_when(period)}",
            assumptions=assumptions,
        )

    def _aggregate(self, slots: Slots) -> ModelAnswer:
        period, assumptions = self._resolve_period(slots)
        metrics = [METRICS[m] for m in slots.metrics]
        assumptions += [m.note for m in metrics if m.note]
        # A shared WHERE only works when all metrics want it. Otherwise use -If conditions.
        wheres = {m.where for m in metrics}
        shared = wheres.pop() if len(wheres) == 1 else ""
        fields = [
            f"{m.sql if shared or not m.where else _conditional(m)} AS {m.alias}" for m in metrics
        ]
        labels = [m.label if i == 0 else _lower_first(m.label) for i, m in enumerate(metrics)]
        names = " and ".join([", ".join(labels[:-1]), labels[-1]] if len(labels) > 1 else labels)
        title = names + (f" by {_readable(slots.dimensions)}" if slots.dimensions else "")

        groups = list(slots.dimensions)
        select = list(slots.dimensions)
        where = self._where(slots, period, shared, *(
            f"{d} != {'0' if d == 'status_code' else chr(39) * 2}" for d in slots.dimensions
        ))  # fmt: skip
        order = f"{metrics[0].alias} {'ASC' if slots.ascending else 'DESC'}"
        limit = ""
        if slots.compare and not slots.grain:
            select.append(f"if(timestamp >= {period.start}, 'current', 'previous') AS period")
            groups.append("period")
            where = where.replace(period.start, period.previous_start, 1)
            order = ", ".join([*slots.dimensions, "period"])
            title += f", {period.label} against the period before"
        elif slots.grain:
            grain, function = _grain_sql(slots.grain, period)
            select.insert(0, f"{function} AS {grain}")
            groups.insert(0, grain)
            order = ", ".join([grain, *slots.dimensions])
            title += f" per {grain}{_when(period)}"
        else:
            title += _when(period)
            if slots.dimensions:
                limit = f" LIMIT {slots.top or 20}"
        sql = f"SELECT {', '.join(select + fields)} FROM events WHERE {where}"
        if groups:
            sql += f" GROUP BY {', '.join(groups)} ORDER BY {order}{limit}"
        return ModelAnswer(kind="sql", sql=sql, title=title, assumptions=assumptions)


def _conditional(metric: MockMetric) -> str:
    return {
        "error_rate_percent": f"round(100 * countIf({metric.where} AND status = 'error') / "
        f"nullIf(countIf({metric.where}), 0), 2)",
        "average_order_revenue": f"round(avgIf(revenue, {metric.where}), 2)",
        "p95_latency_ms": f"round(quantileTDigestIf(0.95)(duration_ms, {metric.where}), 1)",
        "median_latency_ms": f"round(quantileTDigestIf(0.5)(duration_ms, {metric.where}), 1)",
        "average_latency_ms": f"round(avgIf(duration_ms, {metric.where}), 1)",
    }[metric.alias]


def _lower_first(text: str) -> str:
    return text if text.startswith("API") else text[:1].lower() + text[1:]


def _when(period: Period) -> str:
    return f" in {period.label}" if period.label.startswith("the ") else f", {period.label}"


def _readable(dimensions: tuple[str, ...]) -> str:
    names = {"account_id": "account", "source": "service", "event_name": "event type",
             "status_code": "status code"}  # fmt: skip
    return " and ".join(names.get(d, d) for d in dimensions)


def _grain_sql(grain: str, period: Period) -> tuple[str, str]:
    if grain == "auto":
        short = any(w in period.label for w in ("hour", "today", "yesterday", "minute"))
        grain = "hour" if short else "day"
    functions = {
        "minute": "toStartOfMinute(timestamp)", "hour": "toStartOfHour(timestamp)",
        "day": "toDate(timestamp)", "week": "toStartOfWeek(timestamp, 1)",
        "month": "toStartOfMonth(timestamp)",
    }  # fmt: skip
    return grain, functions[grain]
