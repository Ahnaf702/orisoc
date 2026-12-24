"""The only tables, columns and functions that assistant queries may use.

One source of truth: the SQL guard checks against it, the ClickHouse column grants are
generated from it, and the prompt describes it. Free-text and payload columns (message,
properties) and record ids are left out on purpose.
"""

from dataclasses import dataclass
from typing import Literal

ColumnKind = Literal["time", "dimension", "identifier", "measure"]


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
    "account_id": CatalogColumn("String", "dimension", "Customer account; '' when not known"),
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


def build_catalog(database: str) -> Catalog:
    tables = (
        CatalogTable(database, "events", "One row per business or application event", _EVENTS),
        CatalogTable(
            database, "revenue_daily", "Pre-aggregated orders and net revenue", _REVENUE_DAILY
        ),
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
    "lower", "upper", "length", "concat", "substring", "startswith", "endswith", "tuple",
    "and", "or", "not", "equals", "notequals", "in", "case",
})  # fmt: skip
ALLOWED_FUNCTIONS = AGGREGATE_FUNCTIONS | WINDOW_FUNCTIONS | SCALAR_FUNCTIONS
