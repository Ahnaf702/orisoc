# Data model

Migrations are in `clickhouse/migrations`. They run once, in order, and are checked for later edits.

## Tables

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

## Materialized views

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

All of it is generated from a fixed seed. One error message contains a prompt injection on purpose.
