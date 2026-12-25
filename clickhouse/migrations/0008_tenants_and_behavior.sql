-- The registry of tenants. Only the copy in the first tenant's database is used. It is here and
-- not in PostgreSQL because the collector reads it, and its account reaches nothing else.
CREATE TABLE IF NOT EXISTS ${APP_DB}.tenants
(
    slug       String,
    name       String,
    status     LowCardinality(String),
    eps_limit  UInt32,
    settings   String,
    updated_by String,
    updated_at DateTime64(3, 'UTC'),
    version    UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY slug;

ALTER TABLE ${APP_DB}.users ADD COLUMN IF NOT EXISTS tenant LowCardinality(String) DEFAULT 'default';

-- How certain a finding is, and how much it matters here.
ALTER TABLE ${APP_DB}.alerts ADD COLUMN IF NOT EXISTS confidence UInt8 DEFAULT 60;
ALTER TABLE ${APP_DB}.alerts ADD COLUMN IF NOT EXISTS risk_score UInt8 DEFAULT 0;
ALTER TABLE ${APP_DB}.alerts ADD COLUMN IF NOT EXISTS risk_reasons String DEFAULT '[]';

CREATE OR REPLACE VIEW ${APP_DB}.alerts_current AS
SELECT
    a.id AS id, a.rule_id AS rule_id, a.rule_name AS rule_name, a.title AS title,
    a.description AS description, a.severity AS severity,
    if(s.status = '', 'new', s.status) AS status, s.assignee AS assignee,
    a.group_key AS group_key, a.mitre AS mitre, a.first_seen AS first_seen,
    a.last_seen AS last_seen, a.event_count AS event_count, a.src_ip AS src_ip,
    a.dst_ip AS dst_ip, a.user AS user, a.host AS host, a.entities AS entities,
    a.evidence AS evidence, a.threat_score AS threat_score, a.confidence AS confidence,
    a.risk_score AS risk_score, a.risk_reasons AS risk_reasons, a.created_at AS created_at,
    greatest(a.updated_at, s.updated_at) AS updated_at, s.acknowledged_at AS acknowledged_at,
    s.closed_at AS closed_at
FROM (SELECT * FROM ${APP_DB}.alerts FINAL) AS a
LEFT JOIN (SELECT * FROM ${APP_DB}.alert_state FINAL) AS s ON s.alert_id = a.id;

CREATE OR REPLACE VIEW ${ANALYTICS_DB}.alerts
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS SELECT
    id AS alert_id, rule_name, title, severity, status, assignee, first_seen, last_seen,
    event_count, src_ip, dst_ip, user, host, mitre, threat_score, confidence, risk_score,
    created_at, acknowledged_at, closed_at
FROM ${APP_DB}.alerts_current;

-- What each user, host and address does in an hour. Baselines are computed from this small table
-- and not from the events. One event adds up to three rows.
CREATE TABLE IF NOT EXISTS ${ANALYTICS_DB}.entity_hourly
(
    kind            LowCardinality(String),
    entity          String,
    hour            DateTime('UTC'),
    events          SimpleAggregateFunction(sum, UInt64),
    logons          SimpleAggregateFunction(sum, UInt64),
    logon_failures  SimpleAggregateFunction(sum, UInt64),
    admin_actions   SimpleAggregateFunction(sum, UInt64),
    denied          SimpleAggregateFunction(sum, UInt64),
    bytes_out       SimpleAggregateFunction(sum, UInt64),
    threats         SimpleAggregateFunction(sum, UInt64),
    peers           AggregateFunction(uniq, String),
    ports           AggregateFunction(uniq, UInt16),
    processes       AggregateFunction(uniq, String)
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (kind, entity, hour)
TTL hour + INTERVAL 120 DAY DELETE
SETTINGS non_replicated_deduplication_window = 1000;

CREATE MATERIALIZED VIEW IF NOT EXISTS ${ANALYTICS_DB}.entity_hourly_mv
TO ${ANALYTICS_DB}.entity_hourly
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS SELECT
    item.1 AS kind, item.2 AS entity,
    toStartOfHour(toDateTime(timestamp, 'UTC')) AS hour,
    count() AS events,
    countIf(action = 'logon' AND outcome = 'success') AS logons,
    countIf(action = 'logon' AND outcome = 'failure') AS logon_failures,
    countIf(action IN ('privilege_use', 'account_created', 'account_changed', 'account_deleted',
        'group_member_added', 'group_member_removed', 'password_changed', 'config_changed',
        'service_installed', 'task_created', 'log_cleared', 'logging_disabled')) AS admin_actions,
    countIf(action = 'connection_denied') AS denied,
    sum(bytes_out) AS bytes_out,
    countIf(threat_indicator != '') AS threats,
    uniqStateIf(e.item.3, e.item.3 != '') AS peers,
    uniqStateIf(dst_port, dst_port != 0) AS ports,
    uniqStateIf(process, process != '') AS processes
FROM
(
    SELECT *, arrayJoin(arrayFilter(x -> x.2 != '', [
        ('user', user, host), ('host', host, user),
        ('address', if(direction IN ('outbound', 'internal'), src_ip, ''), dst_ip)
    ])) AS item
    FROM ${ANALYTICS_DB}.security_events
) AS e
GROUP BY kind, entity, hour;

-- What behavior analytics found, with the numbers that explain it.
CREATE TABLE IF NOT EXISTS ${ANALYTICS_DB}.anomalies
(
    id          UUID,
    kind        LowCardinality(String),
    entity      String,
    model       LowCardinality(String),
    feature     LowCardinality(String),
    day         Date,
    observed    Float64,
    expected    Float64,
    spread      Float64,
    score       UInt8,
    confidence  UInt8,
    explanation String,
    evidence    String,
    mitre       Array(String),
    first_seen  DateTime64(3, 'UTC'),
    last_seen   DateTime64(3, 'UTC'),
    created_at  DateTime64(3, 'UTC'),
    version     UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY (day, kind, entity, model, feature)
TTL day + INTERVAL 365 DAY DELETE;

CREATE TABLE IF NOT EXISTS ${ANALYTICS_DB}.entity_risk
(
    kind       LowCardinality(String),
    entity     String,
    day        Date,
    score      UInt8,
    reasons    String,
    updated_at DateTime64(3, 'UTC'),
    version    UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY (kind, entity, day)
TTL day + INTERVAL 365 DAY DELETE;

-- What to do with events before they are stored, in the order of position.
CREATE TABLE IF NOT EXISTS ${APP_DB}.routing_rules
(
    id         UUID,
    name       String,
    position   UInt16,
    query      String,
    action     LowCardinality(String),
    settings   String,
    is_enabled Bool,
    is_deleted Bool,
    updated_by String,
    updated_at DateTime64(3, 'UTC'),
    version    UInt64
)
ENGINE = ReplacingMergeTree(version)
ORDER BY id;

-- Every version of every detection rule. detection_rules only keeps the latest.
CREATE TABLE IF NOT EXISTS ${APP_DB}.rule_history
(
    rule_id    UUID,
    ts         DateTime64(3, 'UTC'),
    actor      String,
    is_deleted Bool,
    definition String
)
ENGINE = MergeTree
ORDER BY (rule_id, ts);
