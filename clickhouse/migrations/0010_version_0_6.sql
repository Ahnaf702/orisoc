-- Version 0.6: events under a legal hold, and lists that rules keep. Only new tables.

-- A copy of every event that a hold covers. It has no TTL: only the release of the hold deletes it.
CREATE TABLE IF NOT EXISTS ${ANALYTICS_DB}.held_events
(
    hold_id    UUID,
    event_id   UUID,
    timestamp  DateTime64(3, 'UTC'),
    source_name LowCardinality(String),
    sha256     FixedString(64),
    record     String CODEC(ZSTD(6)),
    held_at    DateTime64(3, 'UTC') DEFAULT now64(3, 'UTC')
)
ENGINE = ReplacingMergeTree
PARTITION BY hold_id
ORDER BY (hold_id, timestamp, event_id);

-- Rows are only added, so a search over a past period finds the list as it was then.
CREATE TABLE IF NOT EXISTS ${APP_DB}.list_entries
(
    list       LowCardinality(String),
    value      String,
    added_at   DateTime64(3, 'UTC'),
    expires_at DateTime64(3, 'UTC'),
    origin     String,
    note       String,
    is_deleted Bool,
    version    UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY (list, value, added_at)
TTL toDateTime(expires_at) + INTERVAL 400 DAY DELETE;
