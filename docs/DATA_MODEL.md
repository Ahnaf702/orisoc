# Data model

ClickHouse holds what is written once and searched often. PostgreSQL holds what people change together.
Migrations are in `clickhouse/migrations` and `postgres/migrations`. They run once, in order, and are checked
for later edits.

**Names with several tenants.** The first tenant has the databases `analytics` and `app`, and a tenant `acme`
has `analytics_acme` and `app_acme` with the same tables. Users, revoked sessions and the list of tenants exist
once, in `app`. In PostgreSQL, all tenants share the tables, and every row carries its tenant.

## Security tables

| Table | Engine | Partition | Sorting key | Kept for |
|---|---|---|---|---|
| `analytics.security_events` | MergeTree | week | source_type, hour, host, timestamp, event_id | per log source |
| `analytics.security_hourly` | SummingMergeTree | month | hour, source, category, action, outcome, severity | 730 days |
| `analytics.source_activity` | AggregatingMergeTree | none | source_name, source_type, hour | 90 days |
| `app.alerts`, `app.alert_state` | ReplacingMergeTree | none | id | 1095 days |
| `app.alert_activity` | MergeTree | none | alert_id, ts | 1095 days |
| `app.indicators` | ReplacingMergeTree | none | type, value, source | until removed |
| `app.intel_lookups` | ReplacingMergeTree | none | provider, type, value | 90 days |
| `analytics.entity_hourly` | AggregatingMergeTree | month | kind, entity, hour | 120 days |
| `analytics.anomalies`, `analytics.entity_risk` | ReplacingMergeTree | none | day, kind, entity | 365 days |
| `app.log_sources`, `custom_parsers`, `detection_rules`, `rule_state`, `routing_rules`, `tenants` | ReplacingMergeTree | none | id or name | unlimited |
| `app.rule_history` | MergeTree | none | rule, time | unlimited |
| `app.service_heartbeats` | MergeTree | none | service, instance, ts | 7 days |

**Weekly partitions**, because logs are many and are usually searched for days, not months.

**Searching text.** `raw` has a full-text index on its words. A search for whole words uses it; a search
with a star reads all rows of the period. Addresses, users, hosts, domains and hashes have Bloom filter
indexes, so a rare value is found quickly in a long period.

**Two times.** `timestamp` is when something happened, `received_at` when the collector got it. The hidden
column `inserted_at` is set by ClickHouse, and shows the detector which events arrived late.

**Retention per row.** `retention_days` comes from the log source, and the table's TTL uses it.

**Cold storage** moves whole partitions, so whole weeks, when `COLD_STORAGE_AFTER_DAYS` is set.

**Behavior.** `entity_hourly` counts per user, host and address what happened in each hour. The analysis reads
only this table, not the events.

**Alerts.** `app.alerts` holds what detection found, and `app.alert_state` what analysts decided. The view
`app.alerts_current` joins them. `analytics.alerts` is a view of it for dashboards and the assistant, without
evidence and history.

The materialized views run with the rights of the administrator who created them. The collector's account
can therefore fill them without being allowed to read anything.

## Tables in PostgreSQL

| Tables | Hold |
|---|---|
| `cases`, `case_alerts`, `case_evidence`, `case_activity` | Cases. The activity is the history and cannot be changed by the application. |
| `assets`, `asset_software`, `asset_vulnerabilities`, `asset_links`, `asset_groups`, `asset_history` | The inventory |
| `response_actions`, `response_audit`, `blocklist` | Response. `response_audit` is a chain of hashes, and a trigger refuses changes. |
| `inputs` | Inputs with their settings, position and last error |
| `credentials` | Encrypted passwords and keys |
| `integration_log`, `input_tests` | What went wrong, and tests that wait for the service `inputs` |
| `attack_chains` | Chains with their stages and state |
| `ai_providers`, `ai_policy`, `ai_log` | Language models, what they may get, and every request. The application can only add to `ai_log`. |
| `conversations`, `messages` | The assistant |
| `saved_searches`, `search_history` | Hunting |
| `report_schedules`, `reports` | Reports, with their PDF and CSV |
| `roles` | Roles that a tenant defined |

Row-level security is forced on every table: a connection sees only rows of the tenant that is set for its
transaction, and without one it sees nothing.

## Tables for business events

| Table | Engine | Partition | Sorting key | Kept for |
|---|---|---|---|---|
| `analytics.events` | MergeTree | month | category, event_name, hour, timestamp, event_id | per event schema |
| `analytics.events_hourly` | AggregatingMergeTree | month | category, event_name, hour, source, country, platform | 730 days |
| `analytics.revenue_daily` | SummingMergeTree | year | day, product, plan, country | 1825 days |
| `app.audit_log` | MergeTree | month | action, ts | 365 days |
| `app.rejected_records` | MergeTree | none | batch_id, row_number | 30 days |
| `app.ingest_batches` | ReplacingMergeTree | none | batch_id | 400 days |
| `app.users`, `saved_views`, `event_schemas` | ReplacingMergeTree | none | id or name | unlimited |
| `app.revoked_tokens` | MergeTree | none | jti | 1 day after expiry |

**MergeTree for events.** Events never change, so no engine that replaces rows is needed. Duplicate
batches are stopped at insert time (`non_replicated_deduplication_window`).

**Monthly partitions.** Expired months can be dropped as a whole, and a 90-day dashboard touches
four partitions. Daily partitions would create too many small parts at this volume.

**Sorting key.** Columns with few distinct values come first. Filters on an event type are fast, and
queries without one still skip data by hour. Bloom filter indexes help lookups by event, user and
import id.

**Types.** `LowCardinality(String)` for repeated text, `Decimal` for money, `Nullable` only for
`duration_ms`, where zero and unknown differ. Properties outside the typed columns go into
`Map(String, String)`.

## Materialized views for business events

Both views run on every insert into `events`.

- `events_hourly_mv` keeps sums plus mergeable states for distinct users (`uniqIfState`) and latency
  percentiles (`quantilesTDigestIfState`). Distinct counts and percentiles cannot be added up, but
  their states can be merged. Both are approximate by design.
- `revenue_daily_mv` keeps orders, refunds and net revenue. Merges are asynchronous, so readers must
  still use `sum()`.

A new view only sees new inserts. To fill it from stored events, add an `INSERT INTO ... SELECT` to
the same migration.

## Event schemas

Each event type has a schema: category, required columns, property rules (type, allowed values,
range) and retention. Nine are built in, and administrators can add or change them under Data, Event
schemas. A change creates a new `schema_version`, which is stored with each event.

Unknown fields and properties are rejected, not dropped. Set `allow_unknown_properties` to accept any
property for an event type.

### Fields

| Field | Rule |
|---|---|
| `event_name`, `timestamp` | Always required. ISO 8601; without an offset it is read as UTC. Not in the future. |
| `event_id` | UUID. Derived from the import and row number when missing. |
| `source`, `environment`, `user_id`, `session_id`, `account_id`, `platform`, `plan`, `product`, `endpoint` | Text up to 200 characters |
| `country` | ISO 3166 two-letter code |
| `status`, `status_code`, `duration_ms` | `ok` or `error`; 0 to 599; milliseconds |
| `revenue` | USD with two decimals. Negative for refunds. |
| `message` | Text up to 4000 characters |
| `properties` | Object with simple values. In CSV: `properties.<name>` columns, or one JSON column. |

## Retention

Every event carries `retention_days`, copied from its schema, and the table's TTL uses it. A changed
schema applies to new events. Administrators can also apply it to stored events, which rewrites the
column in the background. Shortening it deletes older events for good during later merges.

Rollups have their own retention, so totals stay after the events are gone. A dashboard over an old
period can then show different numbers with a filter that needs the raw table, such as plan.

## Sample datasets

| Name | Content |
|---|---|
| `demo-telemetry` | About 120,000 events over 60 days, with a checkout incident 6 days before loading |
| `incident-drill` | About 8,000 events over 24 hours, with an incident in the last 6 hours |
| `soc-demo` | About 26,000 security events over 17 days, with an intrusion in the last 5 hours, network flows, 17 assets and 3 vulnerabilities |

All of it is generated from a fixed seed. One error message contains a prompt injection on purpose.
