-- Normalized security events: one row per log record, whatever system it came from.
--
-- Engine: MergeTree with insert deduplication, so a collector can repeat a batch safely.
-- Partitioning: weekly. Logs arrive with old timestamps after an outage, and daily partitions
-- would split such a batch into too many parts. A year of data is about 52 partitions.
-- Sorting key: source_type has few distinct values, so time filters prune within each of them.
-- Full-text search on the original record uses a text index (needs ClickHouse 26.2 or newer).
CREATE TABLE IF NOT EXISTS ${ANALYTICS_DB}.security_events
(
    event_id         UUID,
    timestamp        DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
    received_at      DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
    -- Set by ClickHouse. Detection uses it to find events that arrived late.
    inserted_at      DateTime('UTC') DEFAULT now('UTC'),
    source_type      LowCardinality(String),
    source_name      LowCardinality(String),
    collector        LowCardinality(String),
    vendor           LowCardinality(String),
    product          LowCardinality(String),
    category         LowCardinality(String),
    action           LowCardinality(String),
    outcome          LowCardinality(String),
    severity         Enum8('informational' = 0, 'low' = 1, 'medium' = 2, 'high' = 3, 'critical' = 4),
    event_code       LowCardinality(String),
    rule_name        String CODEC(ZSTD(1)),
    message          String CODEC(ZSTD(3)),
    host             String CODEC(ZSTD(1)),
    host_ip          String CODEC(ZSTD(1)),
    user             String CODEC(ZSTD(1)),
    user_domain      LowCardinality(String),
    target_user      String CODEC(ZSTD(1)),
    src_ip           String CODEC(ZSTD(1)),
    src_port         UInt16 CODEC(ZSTD(1)),
    src_country      LowCardinality(String),
    dst_ip           String CODEC(ZSTD(1)),
    dst_port         UInt16 CODEC(ZSTD(1)),
    dst_country      LowCardinality(String),
    protocol         LowCardinality(String),
    direction        LowCardinality(String),
    bytes_in         UInt64 CODEC(ZSTD(1)),
    bytes_out        UInt64 CODEC(ZSTD(1)),
    process          String CODEC(ZSTD(1)),
    process_path     String CODEC(ZSTD(1)),
    command_line     String CODEC(ZSTD(3)),
    parent_process   String CODEC(ZSTD(1)),
    file_path        String CODEC(ZSTD(1)),
    file_hash        String CODEC(ZSTD(1)),
    domain           String CODEC(ZSTD(1)),
    url              String CODEC(ZSTD(3)),
    http_method      LowCardinality(String),
    http_status      UInt16,
    user_agent       String CODEC(ZSTD(3)),
    threat_indicator String CODEC(ZSTD(1)),
    threat_source    LowCardinality(String),
    threat_score     UInt8,
    parse_status     LowCardinality(String),
    raw              String CODEC(ZSTD(3)),
    fields           Map(LowCardinality(String), String) CODEC(ZSTD(3)),
    retention_days   UInt16,

    INDEX idx_inserted  inserted_at TYPE minmax GRANULARITY 1,
    INDEX idx_ts        timestamp TYPE minmax GRANULARITY 1,
    INDEX idx_received  received_at TYPE minmax GRANULARITY 1,
    INDEX idx_event_id  event_id  TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX idx_src_ip    src_ip    TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX idx_dst_ip    dst_ip    TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX idx_user      user      TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX idx_host      host      TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX idx_domain    domain    TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX idx_file_hash file_hash TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX idx_threat    threat_indicator TYPE set(100) GRANULARITY 1,
    INDEX idx_raw       raw TYPE text(tokenizer = splitByNonAlpha, preprocessor = lower(raw))
)
ENGINE = MergeTree
PARTITION BY toMonday(timestamp)
ORDER BY (source_type, toStartOfHour(timestamp), host, timestamp, event_id)
TTL toDateTime(timestamp) + toIntervalDay(retention_days) DELETE
SETTINGS index_granularity = 8192, non_replicated_deduplication_window = 1000;

-- Hourly counts for the overview and reports. All measures are plain sums.
-- The views run with the rights of their creator, so the collector's account can insert
-- events without being able to read any.
CREATE TABLE IF NOT EXISTS ${ANALYTICS_DB}.security_hourly
(
    hour        DateTime('UTC'),
    source_type LowCardinality(String),
    source_name LowCardinality(String),
    category    LowCardinality(String),
    action      LowCardinality(String),
    outcome     LowCardinality(String),
    severity    Enum8('informational' = 0, 'low' = 1, 'medium' = 2, 'high' = 3, 'critical' = 4),
    events      UInt64,
    threats     UInt64,
    unparsed    UInt64
)
ENGINE = SummingMergeTree((events, threats, unparsed))
PARTITION BY toYYYYMM(hour)
ORDER BY (hour, source_type, source_name, category, action, outcome, severity)
TTL hour + INTERVAL 730 DAY DELETE
SETTINGS non_replicated_deduplication_window = 1000;

CREATE MATERIALIZED VIEW IF NOT EXISTS ${ANALYTICS_DB}.security_hourly_mv
TO ${ANALYTICS_DB}.security_hourly
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS SELECT
    toStartOfHour(toDateTime(timestamp, 'UTC')) AS hour,
    source_type, source_name, category, action, outcome, severity,
    count() AS events,
    countIf(threat_indicator != '') AS threats,
    countIf(parse_status = 'failed') AS unparsed
FROM ${ANALYTICS_DB}.security_events
GROUP BY hour, source_type, source_name, category, action, outcome, severity;

-- When each source was last heard from. Uses the arrival time, not the time in the log.
CREATE TABLE IF NOT EXISTS ${ANALYTICS_DB}.source_activity
(
    source_name   LowCardinality(String),
    source_type   LowCardinality(String),
    hour          DateTime('UTC'),
    events        SimpleAggregateFunction(sum, UInt64),
    unparsed      SimpleAggregateFunction(sum, UInt64),
    bytes         SimpleAggregateFunction(sum, UInt64),
    last_received SimpleAggregateFunction(max, DateTime64(3, 'UTC'))
)
ENGINE = AggregatingMergeTree
ORDER BY (source_name, source_type, hour)
TTL hour + INTERVAL 90 DAY DELETE
SETTINGS non_replicated_deduplication_window = 1000;

CREATE MATERIALIZED VIEW IF NOT EXISTS ${ANALYTICS_DB}.source_activity_mv
TO ${ANALYTICS_DB}.source_activity
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS SELECT
    source_name, source_type,
    toStartOfHour(toDateTime(received_at, 'UTC')) AS hour,
    count() AS events,
    countIf(parse_status = 'failed') AS unparsed,
    sum(length(raw)) AS bytes,
    max(received_at) AS last_received
FROM ${ANALYTICS_DB}.security_events
GROUP BY source_name, source_type, hour;
