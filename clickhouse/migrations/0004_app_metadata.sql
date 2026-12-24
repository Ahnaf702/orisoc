-- Application metadata. Mutable records use ReplacingMergeTree(version): an update is an
-- insert with a higher version, and readers use FINAL. Low write volume makes this safe.
CREATE TABLE IF NOT EXISTS ${APP_DB}.users
(
    id            UUID,
    email         String,
    display_name  String,
    password_hash String,
    role          LowCardinality(String),
    is_active     Bool,
    token_version UInt32,
    created_at    DateTime64(3, 'UTC'),
    updated_at    DateTime64(3, 'UTC'),
    version       UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY id;

CREATE TABLE IF NOT EXISTS ${APP_DB}.revoked_tokens
(
    jti        String,
    expires_at DateTime('UTC')
)
ENGINE = MergeTree
ORDER BY jti
TTL expires_at + INTERVAL 1 DAY DELETE;

CREATE TABLE IF NOT EXISTS ${APP_DB}.saved_views
(
    id         UUID,
    owner_id   UUID,
    owner_name String,
    name       String,
    shared     Bool,
    config     String,
    is_deleted Bool,
    created_at DateTime64(3, 'UTC'),
    updated_at DateTime64(3, 'UTC'),
    version    UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY id;

CREATE TABLE IF NOT EXISTS ${APP_DB}.event_schemas
(
    event_name     String,
    category       LowCardinality(String),
    description    String,
    definition     String,
    retention_days UInt16,
    schema_version UInt16,
    is_active      Bool,
    updated_by     String,
    updated_at     DateTime64(3, 'UTC'),
    version        UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY event_name;

CREATE TABLE IF NOT EXISTS ${APP_DB}.ingest_batches
(
    batch_id        UUID,
    idempotency_key String,
    origin          LowCardinality(String),
    file_name       String,
    format          LowCardinality(String),
    status          LowCardinality(String),
    received        UInt64,
    accepted        UInt64,
    rejected        UInt64,
    error           String,
    actor_email     String,
    started_at      DateTime64(3, 'UTC'),
    finished_at     DateTime64(3, 'UTC'),
    version         UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY batch_id
TTL toDateTime(started_at) + INTERVAL 400 DAY DELETE;

CREATE TABLE IF NOT EXISTS ${APP_DB}.rejected_records
(
    batch_id   UUID,
    row_number UInt64,
    errors     Array(String),
    raw        String CODEC(ZSTD(3)),
    created_at DateTime('UTC') DEFAULT now()
)
ENGINE = MergeTree
ORDER BY (batch_id, row_number)
TTL created_at + INTERVAL 30 DAY DELETE;
