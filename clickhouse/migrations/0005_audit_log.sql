-- Append-only: the application account has INSERT and SELECT here, never ALTER or DELETE.
CREATE TABLE IF NOT EXISTS ${APP_DB}.audit_log
(
    ts          DateTime64(3, 'UTC') DEFAULT now64(3),
    event_id    UUID DEFAULT generateUUIDv4(),
    actor_id    String,
    actor_email String,
    actor_role  LowCardinality(String),
    action      LowCardinality(String),
    resource    String,
    outcome     LowCardinality(String),
    ip          String,
    request_id  String,
    details     String CODEC(ZSTD(3))
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (action, ts)
TTL toDateTime(ts) + INTERVAL 365 DAY DELETE;
