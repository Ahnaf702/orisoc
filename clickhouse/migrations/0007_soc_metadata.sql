-- SOC metadata. As in 0004, mutable records are ReplacingMergeTree rows read with FINAL.
CREATE TABLE IF NOT EXISTS ${APP_DB}.log_sources
(
    id             UUID,
    name           String,
    parser         String,
    transport      LowCardinality(String),
    senders        Array(String),
    timezone       String,
    retention_days UInt16,
    silent_minutes UInt32,
    key_hash       String,
    key_hint       String,
    is_enabled     Bool,
    is_deleted     Bool,
    updated_by     String,
    updated_at     DateTime64(3, 'UTC'),
    version        UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY id;

CREATE TABLE IF NOT EXISTS ${APP_DB}.custom_parsers
(
    name        String,
    description String,
    definition  String,
    is_deleted  Bool,
    updated_by  String,
    updated_at  DateTime64(3, 'UTC'),
    version     UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY name;

CREATE TABLE IF NOT EXISTS ${APP_DB}.detection_rules
(
    id          UUID,
    name        String,
    description String,
    severity    LowCardinality(String),
    is_enabled  Bool,
    is_builtin  Bool,
    is_deleted  Bool,
    definition  String,
    updated_by  String,
    updated_at  DateTime64(3, 'UTC'),
    version     UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY id;

CREATE TABLE IF NOT EXISTS ${APP_DB}.rule_state
(
    rule_id      UUID,
    evaluated_to DateTime64(3, 'UTC'),
    last_run     DateTime64(3, 'UTC'),
    duration_ms  UInt32,
    alerts       UInt32,
    error        String,
    version      UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY rule_id;

CREATE TABLE IF NOT EXISTS ${APP_DB}.alerts
(
    id              UUID,
    rule_id         UUID,
    rule_name       String,
    title           String,
    description     String,
    severity        Enum8('informational' = 0, 'low' = 1, 'medium' = 2, 'high' = 3, 'critical' = 4),
    group_key       String,
    mitre           Array(String),
    first_seen      DateTime64(3, 'UTC'),
    last_seen       DateTime64(3, 'UTC'),
    event_count     UInt64,
    src_ip          String,
    dst_ip          String,
    user            String,
    host            String,
    entities        String,
    evidence        String,
    threat_score    UInt8,
    created_at      DateTime64(3, 'UTC'),
    updated_at      DateTime64(3, 'UTC'),
    version         UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY id
TTL toDateTime(created_at) + INTERVAL 1095 DAY DELETE;

-- What analysts decide. Detection writes the table above and people write this one, so neither
-- can undo a change of the other.
CREATE TABLE IF NOT EXISTS ${APP_DB}.alert_state
(
    alert_id        UUID,
    status          LowCardinality(String),
    assignee        String,
    acknowledged_at Nullable(DateTime64(3, 'UTC')),
    closed_at       Nullable(DateTime64(3, 'UTC')),
    updated_at      DateTime64(3, 'UTC'),
    version         UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY alert_id
TTL toDateTime(updated_at) + INTERVAL 1095 DAY DELETE;

CREATE VIEW IF NOT EXISTS ${APP_DB}.alerts_current AS
SELECT
    a.id AS id, a.rule_id AS rule_id, a.rule_name AS rule_name, a.title AS title,
    a.description AS description, a.severity AS severity,
    if(s.status = '', 'new', s.status) AS status, s.assignee AS assignee,
    a.group_key AS group_key, a.mitre AS mitre, a.first_seen AS first_seen,
    a.last_seen AS last_seen, a.event_count AS event_count, a.src_ip AS src_ip,
    a.dst_ip AS dst_ip, a.user AS user, a.host AS host, a.entities AS entities,
    a.evidence AS evidence, a.threat_score AS threat_score, a.created_at AS created_at,
    greatest(a.updated_at, s.updated_at) AS updated_at, s.acknowledged_at AS acknowledged_at,
    s.closed_at AS closed_at
FROM (SELECT * FROM ${APP_DB}.alerts FINAL) AS a
LEFT JOIN (SELECT * FROM ${APP_DB}.alert_state FINAL) AS s ON s.alert_id = a.id;

-- What happened to an alert: status changes, notes, enrichment, summaries. Append-only.
CREATE TABLE IF NOT EXISTS ${APP_DB}.alert_activity
(
    alert_id UUID,
    ts       DateTime64(3, 'UTC'),
    id       UUID,
    kind     LowCardinality(String),
    actor    String,
    text     String,
    data     String
)
ENGINE = MergeTree
ORDER BY (alert_id, ts, id)
TTL toDateTime(ts) + INTERVAL 1095 DAY DELETE;

-- Indicators of compromise, matched against events as they arrive.
CREATE TABLE IF NOT EXISTS ${APP_DB}.indicators
(
    type        LowCardinality(String),
    value       String,
    source      LowCardinality(String),
    score       UInt8,
    description String,
    labels      Array(String),
    external_id String,
    valid_until Nullable(DateTime('UTC')),
    is_deleted  Bool,
    updated_at  DateTime64(3, 'UTC'),
    version     UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY (type, value, source);

-- Cached answers from threat intelligence services, so that quotas are not wasted.
CREATE TABLE IF NOT EXISTS ${APP_DB}.intel_lookups
(
    provider   LowCardinality(String),
    type       LowCardinality(String),
    value      String,
    verdict    LowCardinality(String),
    score      UInt8,
    result     String,
    looked_up  DateTime64(3, 'UTC'),
    version    UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY (provider, type, value)
TTL toDateTime(looked_up) + INTERVAL 90 DAY DELETE;

CREATE TABLE IF NOT EXISTS ${APP_DB}.service_heartbeats
(
    service  LowCardinality(String),
    instance String,
    ts       DateTime64(3, 'UTC'),
    stats    String
)
ENGINE = MergeTree
ORDER BY (service, instance, ts)
TTL toDateTime(ts) + INTERVAL 7 DAY DELETE;

-- A readable view of alerts for dashboards and the assistant. It runs with the rights of the
-- account that created it, so readers need no access to the application database.
CREATE VIEW IF NOT EXISTS ${ANALYTICS_DB}.alerts
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS SELECT
    id AS alert_id, rule_name, title, severity, status, assignee, first_seen, last_seen,
    event_count, src_ip, dst_ip, user, host, mitre, threat_score, created_at, acknowledged_at,
    closed_at
FROM ${APP_DB}.alerts_current;
