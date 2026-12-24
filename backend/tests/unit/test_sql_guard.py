import pytest

from app.ai.catalog import build_catalog
from app.ai.sql_guard import SqlGuard, SqlRejectedError

guard = SqlGuard(build_catalog("analytics"), max_rows=1000)

ALLOWED = [
    "SELECT count() AS n FROM events",
    "SELECT toDate(timestamp) AS day, uniq(user_id) AS u FROM analytics.events GROUP BY day",
    "SELECT uniqIf(user_id, user_id != '') AS u FROM events WHERE country IN ('US', 'GB')",
    "SELECT count(DISTINCT user_id) AS u FROM events",
    "SELECT quantileTDigestIf(0.95)(duration_ms, status = 'ok') AS p FROM events",
    "SELECT product, sum(revenue) AS r FROM revenue_daily WHERE day >= today() - 6 GROUP BY product",
    "WITH d AS (SELECT toDate(timestamp) AS day, count() AS n FROM events GROUP BY day) "
    "SELECT day, n, lagInFrame(n) OVER (ORDER BY day) AS before FROM d",
    "SELECT country, count() AS n FROM events GROUP BY country "
    "UNION ALL SELECT plan, count() AS n FROM events GROUP BY plan",
    "SELECT CASE WHEN country = 'US' THEN 'us' ELSE 'other' END AS g, count() AS n "
    "FROM events GROUP BY g",
]


@pytest.mark.parametrize("sql", ALLOWED)
def test_accepts_ordinary_analytics(sql: str) -> None:
    assert guard.check(sql).sql.startswith(("SELECT", "WITH"))


REJECTED = {
    # other statements
    "DROP TABLE analytics.events": "Only SELECT",
    "INSERT INTO events (event_name) VALUES ('x')": "Only SELECT",
    "ALTER TABLE events DELETE WHERE 1": "Only SELECT",
    "SHOW TABLES": "Only SELECT",
    "SELECT count() FROM events; DROP TABLE events": "Only one statement",
    "SELECT count() FROM events; SELECT 1": "Only one statement",
    "": "empty",
    # other tables
    "SELECT password_hash FROM app.users": "app.users",
    "SELECT name FROM system.users": "system.users",
    "SELECT count() FROM information_schema.tables": "information_schema.tables",
    "SELECT count() FROM analytics.events_hourly": "events_hourly",
    "SELECT count() FROM events WHERE country IN (SELECT email FROM app.users)": "app.users",
    "SELECT count() FROM events JOIN app.users AS u ON 1 = 1": "app.users",
    "WITH x AS (SELECT email FROM app.users) SELECT count() FROM x": "app.users",
    "SELECT 1": "must read one of the available tables",
    # table functions and side channels
    "SELECT count() FROM url('http://evil.test/', 'CSV', 'a String')": "Table functions",
    "SELECT count() FROM file('/etc/passwd', 'CSV', 'a String')": "Table functions",
    "SELECT count() FROM remote('evil:9000', 'app', 'users')": "Table functions",
    "SELECT count() FROM events, numbers(1000000000)": "Table functions",
    "SELECT count() FROM events WHERE sleep(3) = 0": "sleep",
    "SELECT count() FROM events WHERE sleepEachRow(1) = 0": "sleepEachRow",
    "SELECT dictGet('d', 'a', 1) AS x, count() AS n FROM events": "dictGet",
    "SELECT currentUser() AS u, count() AS n FROM events": "",
    "SELECT getSetting('readonly') AS u, count() AS n FROM events": "getSetting",
    "SELECT `sleep`(3) AS x, count() AS n FROM events": "",
    # limits and output
    "SELECT count() FROM events SETTINGS max_execution_time = 1000": "",
    "SELECT count() FROM events FORMAT JSON": "",
    "SELECT count() FROM events INTO OUTFILE '/tmp/x'": "",
    "SELECT country FROM events LIMIT 1 BY country": "",
    # columns
    "SELECT * FROM events": "SELECT *",
    "SELECT events.* FROM events": "",
    "SELECT COLUMNS('.*') FROM events": "",
    "SELECT message FROM events": "message",
    "SELECT properties FROM events": "properties",
    "SELECT properties['a'] AS a FROM events": "",
    "SELECT batch_id FROM events": "batch_id",
    # people are counted, never listed
    "SELECT user_id FROM events": "distinct count",
    "SELECT user_id, count() AS n FROM events GROUP BY user_id": "distinct count",
    "SELECT count() AS n FROM events WHERE user_id = 'user_00001'": "distinct count",
    "SELECT any(user_id) AS u FROM events": "distinct count",
    "SELECT max(session_id) AS u FROM events": "distinct count",
    "SELECT count() AS user_id FROM events": "alias",
}


@pytest.mark.parametrize(("sql", "reason"), REJECTED.items())
def test_rejects(sql: str, reason: str) -> None:
    with pytest.raises(SqlRejectedError) as error:
        guard.check(sql)
    assert reason in str(error.value)


def test_adds_and_lowers_the_limit() -> None:
    assert guard.check("SELECT country FROM events").sql.endswith("LIMIT 1000")
    assert guard.check("SELECT country FROM events LIMIT 999999").limit == 1000
    assert guard.check("SELECT country FROM events LIMIT 5").limit == 5
    with pytest.raises(SqlRejectedError, match="plain number"):
        guard.check("SELECT country FROM events LIMIT 5 + 5")


def test_removes_comments_and_adds_the_database() -> None:
    checked = guard.check("SELECT count() AS n /* hidden */ FROM events -- more")
    assert "hidden" not in checked.sql
    assert "more" not in checked.sql
    assert "analytics.events" in checked.sql


def test_text_in_literals_is_only_text() -> None:
    sql = "SELECT count() AS n FROM events WHERE endpoint = 'x); DROP TABLE events; --'"
    assert "'x); DROP TABLE events; --'" in guard.check(sql).sql


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("SELECT count() AS n FROM events", True),
        ("SELECT country, count() AS n FROM events GROUP BY country", True),
        ("SELECT timestamp, country FROM events", False),
        ("WITH r AS (SELECT country AS c FROM events) SELECT count() AS n FROM r", False),
        ("SELECT country AS a FROM events UNION ALL SELECT plan FROM events GROUP BY plan", False),
    ],
)
def test_marks_queries_that_return_single_events(sql: str, expected: bool) -> None:
    assert guard.check(sql).aggregate_only is expected


def test_rejects_oversized_queries() -> None:
    with pytest.raises(SqlRejectedError, match="longer"):
        guard.check("SELECT count() FROM events WHERE country = '" + "x" * 9000 + "'")
    deep = "SELECT count() AS n FROM events WHERE " + " OR ".join(["revenue > 1"] * 600)
    with pytest.raises(SqlRejectedError):
        guard.check(deep)
