-- Raw events. One wide table with typed columns for everything that is filtered,
-- grouped or aggregated often, and a Map for the long tail.
--
-- Engine: MergeTree. Duplicate batches are dropped by insert_deduplication_token,
-- which needs non_replicated_deduplication_window on a non-replicated table.
-- Partitioning: monthly, so expired months are dropped cheaply and a dashboard range
-- touches few partitions. Never partition by a high-cardinality column.
-- Sorting key: low-cardinality columns first. Queries without an event_name filter
-- still prune granules by hour, because the prefix has few distinct values.
-- Retention: every row carries its own retention_days (copied from its event schema).
CREATE TABLE IF NOT EXISTS ${ANALYTICS_DB}.events
(
    event_id       UUID,
    timestamp      DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
    received_at    DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(Delta, ZSTD(1)),
    category       LowCardinality(String),
    event_name     LowCardinality(String),
    source         LowCardinality(String),
    environment    LowCardinality(String),
    user_id        String CODEC(ZSTD(1)),
    session_id     String CODEC(ZSTD(1)),
    account_id     String CODEC(ZSTD(1)),
    country        LowCardinality(String),
    platform       LowCardinality(String),
    plan           LowCardinality(String),
    product        LowCardinality(String),
    endpoint       LowCardinality(String),
    status         LowCardinality(String),
    status_code    UInt16,
    duration_ms    Nullable(Float64) CODEC(ZSTD(1)),
    revenue        Decimal(18, 2) CODEC(ZSTD(1)),
    message        String CODEC(ZSTD(3)),
    properties     Map(LowCardinality(String), String) CODEC(ZSTD(3)),
    batch_id       UUID,
    schema_version UInt16,
    retention_days UInt16,

    INDEX idx_event_id event_id TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX idx_user_id  user_id  TYPE bloom_filter(0.01) GRANULARITY 2,
    INDEX idx_batch_id batch_id TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_ts       timestamp TYPE minmax GRANULARITY 1
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(timestamp)
ORDER BY (category, event_name, toStartOfHour(timestamp), timestamp, event_id)
TTL toDateTime(timestamp) + toIntervalDay(retention_days) DELETE
SETTINGS index_granularity = 8192, non_replicated_deduplication_window = 1000;
