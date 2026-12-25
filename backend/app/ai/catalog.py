"""The only tables, columns and functions that assistant queries may use.

One source of truth: the SQL guard checks against it, the ClickHouse column grants are
generated from it, and the prompt describes it. Free-text and payload columns (message,
properties, raw, url, command_line) and record ids are left out on purpose.
"""

from dataclasses import dataclass
from typing import Literal

# identifier: only for distinct counts. entity: names a person, computer or address; analysts may
# list it, but a result that holds one is never sent to an external model.
ColumnKind = Literal["time", "dimension", "identifier", "entity", "measure"]


@dataclass(frozen=True)
class CatalogColumn:
    type: str
    kind: ColumnKind
    description: str


@dataclass(frozen=True)
class CatalogTable:
    database: str
    name: str
    description: str
    columns: dict[str, CatalogColumn]


@dataclass(frozen=True)
class Catalog:
    database: str
    tables: dict[str, CatalogTable]


_EVENTS: dict[str, CatalogColumn] = {
    "timestamp": CatalogColumn("DateTime64(3, 'UTC')", "time", "When the event happened, UTC"),
    "category": CatalogColumn("String", "dimension", "'business' or 'application'"),
    "event_name": CatalogColumn("String", "dimension", "Event type, see the list below"),
    "source": CatalogColumn("String", "dimension", "Service that sent the event"),
    "environment": CatalogColumn("String", "dimension", "'production' or 'staging'"),
    "user_id": CatalogColumn("String", "identifier", "User; only for distinct counts"),
    "session_id": CatalogColumn("String", "identifier", "Session; only for distinct counts"),
    "account_id": CatalogColumn("String", "entity", "Customer account; '' when not known"),
    "country": CatalogColumn("String", "dimension", "ISO 3166 two-letter code"),
    "platform": CatalogColumn("String", "dimension", "'web', 'ios' or 'android'"),
    "plan": CatalogColumn("String", "dimension", "'free', 'starter', 'pro' or 'enterprise'"),
    "product": CatalogColumn("String", "dimension", "Product on orders and refunds, else ''"),
    "endpoint": CatalogColumn("String", "dimension", "API path on api_request events, else ''"),
    "status": CatalogColumn("String", "dimension", "'ok' or 'error'"),
    "status_code": CatalogColumn("UInt16", "dimension", "HTTP status on api_request, else 0"),
    "duration_ms": CatalogColumn("Nullable(Float64)", "measure", "Duration in ms, NULL if unknown"),
    "revenue": CatalogColumn(
        "Decimal(18, 2)", "measure", "USD. Positive on order_completed, negative on order_refunded"
    ),
}

_REVENUE_DAILY: dict[str, CatalogColumn] = {
    "day": CatalogColumn("Date", "time", "UTC calendar day"),
    "product": CatalogColumn("String", "dimension", "Product"),
    "plan": CatalogColumn("String", "dimension", "Plan of the buying account"),
    "country": CatalogColumn("String", "dimension", "ISO 3166 two-letter code"),
    "orders": CatalogColumn("UInt64", "measure", "Completed orders; always wrap in sum()"),
    "refunds": CatalogColumn("UInt64", "measure", "Refunded orders; always wrap in sum()"),
    "revenue": CatalogColumn("Decimal(38, 2)", "measure", "Net USD; always wrap in sum()"),
}


_WORD, _IP = "String", "Canonical address, '' when unknown"
_SECURITY_EVENTS: dict[str, CatalogColumn] = {
    "timestamp": CatalogColumn("DateTime64(3, 'UTC')", "time", "When it happened, UTC"),
    "source_type": CatalogColumn(_WORD, "dimension", "Log format, see the list below"),
    "source_name": CatalogColumn(_WORD, "dimension", "Configured log source"),
    "vendor": CatalogColumn(_WORD, "dimension", "Vendor of the product"),
    "product": CatalogColumn(_WORD, "dimension", "Product that wrote the log"),
    "category": CatalogColumn(_WORD, "dimension", "Kind of activity, see the list below"),
    "action": CatalogColumn(_WORD, "dimension", "What happened, see the list below"),
    "outcome": CatalogColumn(_WORD, "dimension", "'success', 'failure' or 'unknown'"),
    "severity": CatalogColumn(
        "Enum8", "dimension", "'informational' < 'low' < 'medium' < 'high' < 'critical'"
    ),
    "event_code": CatalogColumn(_WORD, "dimension", "Event number or name of the vendor"),
    "rule_name": CatalogColumn(_WORD, "dimension", "Firewall policy or signature"),
    "host": CatalogColumn(_WORD, "entity", "Computer or device, lower case"),
    "user": CatalogColumn(_WORD, "entity", "Acting user, lower case, without domain"),
    "user_domain": CatalogColumn(_WORD, "dimension", "Domain of the user"),
    "target_user": CatalogColumn(_WORD, "entity", "Account that was changed"),
    "src_ip": CatalogColumn(_WORD, "entity", _IP),
    "src_country": CatalogColumn(_WORD, "dimension", "Country of the source, if known"),
    "dst_ip": CatalogColumn(_WORD, "entity", _IP),
    "dst_port": CatalogColumn("UInt16", "dimension", "Destination port, 0 when unknown"),
    "protocol": CatalogColumn(_WORD, "dimension", "'tcp', 'udp', 'ssh', ..."),
    "direction": CatalogColumn(_WORD, "dimension", "'inbound', 'outbound', 'internal', 'external'"),
    "bytes_in": CatalogColumn("UInt64", "measure", "Bytes received by the source"),
    "bytes_out": CatalogColumn("UInt64", "measure", "Bytes sent by the source"),
    "process": CatalogColumn(_WORD, "dimension", "Process name, lower case"),
    "domain": CatalogColumn(_WORD, "entity", "Domain name in DNS, web and TLS events"),
    "threat_indicator": CatalogColumn(_WORD, "entity", "Known-bad value in the event, else ''"),
    "threat_source": CatalogColumn(_WORD, "dimension", "Where the indicator came from"),
    "parse_status": CatalogColumn(_WORD, "dimension", "'parsed', 'partial' or 'failed'"),
}

_ALERTS: dict[str, CatalogColumn] = {
    "created_at": CatalogColumn("DateTime64(3, 'UTC')", "time", "When the alert was raised, UTC"),
    "first_seen": CatalogColumn("DateTime64(3, 'UTC')", "time", "First event of the alert"),
    "last_seen": CatalogColumn("DateTime64(3, 'UTC')", "time", "Last event of the alert"),
    "closed_at": CatalogColumn("Nullable(DateTime64)", "time", "When it was closed, or NULL"),
    "acknowledged_at": CatalogColumn("Nullable(DateTime64)", "time", "First reaction, or NULL"),
    "rule_name": CatalogColumn(_WORD, "dimension", "Detection rule"),
    "severity": CatalogColumn(
        "Enum8", "dimension", "'informational' < 'low' < 'medium' < 'high' < 'critical'"
    ),
    "status": CatalogColumn(
        _WORD, "dimension", "'new', 'investigating', 'resolved' or 'false_positive'"
    ),
    "assignee": CatalogColumn(_WORD, "entity", "Analyst, '' when nobody"),
    "src_ip": CatalogColumn(_WORD, "entity", "Main source address"),
    "dst_ip": CatalogColumn(_WORD, "entity", "Main destination address"),
    "user": CatalogColumn(_WORD, "entity", "Main user"),
    "host": CatalogColumn(_WORD, "entity", "Main host"),
    "event_count": CatalogColumn("UInt64", "measure", "Events behind the alert"),
}


def build_catalog(database: str) -> Catalog:
    tables = (
        CatalogTable(database, "events", "One row per business or application event", _EVENTS),
        CatalogTable(
            database, "revenue_daily", "Pre-aggregated orders and net revenue", _REVENUE_DAILY
        ),
        CatalogTable(
            database, "security_events", "One row per security log record", _SECURITY_EVENTS
        ),
        CatalogTable(database, "alerts", "One row per security alert", _ALERTS),
    )
    return Catalog(database=database, tables={t.name: t for t in tables})


# Lower-cased names of functions that may appear in a query. Everything else is refused,
# including table functions (url, file, s3, remote, ...), dictionaries and sleep().
DISTINCT_FUNCTIONS = frozenset({"uniq", "uniqexact", "uniqif", "uniqexactif", "uniqcombined"})
AGGREGATE_FUNCTIONS = DISTINCT_FUNCTIONS | {
    "count", "countif", "sum", "sumif", "avg", "avgif", "min", "minif", "max", "maxif",
    "quantile", "quantileif", "quantiles", "quantilesif", "quantileexact", "quantiletdigest",
    "quantiletdigestif", "quantileexactif", "median", "medianif", "stddevpop", "stddevsamp",
    "varpop", "varsamp", "corr", "argmin", "argmax", "any",
}  # fmt: skip
WINDOW_FUNCTIONS = frozenset(
    {"row_number", "rank", "dense_rank", "lag", "lead", "laginframe", "leadinframe", "first_value",
     "last_value"}
)  # fmt: skip
SCALAR_FUNCTIONS = frozenset({
    "now", "today", "yesterday", "todate", "todatetime", "todatetime64", "tostartofminute",
    "tostartoffiveminutes", "tostartoffiveminute", "tostartoftenminutes",
    "tostartoffifteenminutes", "tostartofhour", "tostartofday", "tostartofweek", "tomonday",
    "tostartofmonth", "tostartofquarter", "tostartofyear", "tostartofinterval", "tohour",
    "todayofweek", "todayofmonth", "tomonth", "toyear", "toquarter", "toyyyymm", "toyyyymmdd",
    "datediff", "date_diff", "dateadd", "datesub", "date_add", "date_sub", "date_trunc",
    "datetrunc", "formatdatetime", "addminutes", "addhours", "adddays", "addweeks", "addmonths",
    "addyears", "subtractminutes", "subtracthours", "subtractdays", "subtractweeks",
    "subtractmonths", "subtractyears", "tointervalminute", "tointervalhour", "tointervalday",
    "tointervalweek", "tointervalmonth", "tointervalquarter", "tointervalyear",
    "round", "floor", "ceil", "ceiling", "abs", "least", "greatest", "sqrt", "log", "exp",
    "divide", "multiply", "plus", "minus", "intdiv", "modulo", "tofloat64", "tofloat32",
    "toint64", "toint32", "touint64", "touint32", "touint8", "todecimal64", "tostring", "cast",
    "if", "multiif", "coalesce", "ifnull", "nullif", "isnull", "isnotnull", "isnan", "isfinite",
    "lower", "upper", "length", "isipaddressinrange", "positioncaseinsensitive",
    "concat", "substring", "startswith", "endswith", "tuple",
    "and", "or", "not", "equals", "notequals", "in", "case",
})  # fmt: skip
ALLOWED_FUNCTIONS = AGGREGATE_FUNCTIONS | WINDOW_FUNCTIONS | SCALAR_FUNCTIONS
