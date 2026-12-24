-- Hourly rollup for dashboards. AggregatingMergeTree stores mergeable states, so
-- distinct users and percentiles stay correct when hours are combined.
CREATE TABLE IF NOT EXISTS ${ANALYTICS_DB}.events_hourly
(
    hour           DateTime('UTC'),
    category       LowCardinality(String),
    event_name     LowCardinality(String),
    source         LowCardinality(String),
    country        LowCardinality(String),
    platform       LowCardinality(String),
    events         SimpleAggregateFunction(sum, UInt64),
    errors         SimpleAggregateFunction(sum, UInt64),
    orders         SimpleAggregateFunction(sum, UInt64),
    signups        SimpleAggregateFunction(sum, UInt64),
    requests       SimpleAggregateFunction(sum, UInt64),
    failed_requests SimpleAggregateFunction(sum, UInt64),
    revenue        SimpleAggregateFunction(sum, Decimal(38, 2)),
    users_state    AggregateFunction(uniqIf, String, UInt8),
    latency_state  AggregateFunction(quantilesTDigestIf(0.5, 0.95, 0.99), Float64, UInt8)
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (category, event_name, hour, source, country, platform)
TTL hour + INTERVAL 730 DAY DELETE
SETTINGS non_replicated_deduplication_window = 1000;

CREATE MATERIALIZED VIEW IF NOT EXISTS ${ANALYTICS_DB}.events_hourly_mv
TO ${ANALYTICS_DB}.events_hourly
AS SELECT
    toStartOfHour(toDateTime(timestamp, 'UTC')) AS hour,
    category, event_name, source, country, platform,
    count() AS events,
    countIf(status = 'error') AS errors,
    countIf(event_name = 'order_completed') AS orders,
    countIf(event_name = 'signup_completed') AS signups,
    countIf(event_name = 'api_request') AS requests,
    countIf(event_name = 'api_request' AND status = 'error') AS failed_requests,
    sum(events.revenue) AS revenue,
    uniqIfState(user_id, toUInt8(user_id != '')) AS users_state,
    quantilesTDigestIfState(0.5, 0.95, 0.99)(
        ifNull(duration_ms, 0), toUInt8(event_name = 'api_request' AND isNotNull(duration_ms))
    ) AS latency_state
FROM ${ANALYTICS_DB}.events
GROUP BY hour, category, event_name, source, country, platform;

-- Daily revenue. SummingMergeTree adds rows with the same key during merges, so
-- readers must still use sum(): merges are asynchronous.
CREATE TABLE IF NOT EXISTS ${ANALYTICS_DB}.revenue_daily
(
    day      Date,
    product  LowCardinality(String),
    plan     LowCardinality(String),
    country  LowCardinality(String),
    orders   UInt64,
    refunds  UInt64,
    revenue  Decimal(38, 2)
)
ENGINE = SummingMergeTree((orders, refunds, revenue))
PARTITION BY toYear(day)
ORDER BY (day, product, plan, country)
TTL day + INTERVAL 1825 DAY DELETE
SETTINGS non_replicated_deduplication_window = 1000;

CREATE MATERIALIZED VIEW IF NOT EXISTS ${ANALYTICS_DB}.revenue_daily_mv
TO ${ANALYTICS_DB}.revenue_daily
AS SELECT
    toDate(timestamp, 'UTC') AS day,
    product, plan, country,
    countIf(event_name = 'order_completed') AS orders,
    countIf(event_name = 'order_refunded') AS refunds,
    sum(events.revenue) AS revenue
FROM ${ANALYTICS_DB}.events
WHERE event_name IN ('order_completed', 'order_refunded')
GROUP BY day, product, plan, country;
