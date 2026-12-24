# Architecture

```mermaid
flowchart TB
    browser["Browser<br/>React, TypeScript"] --> nginx["nginx<br/>static files, API proxy"]
    script["Scripts"] --> nginx
    nginx --> api

    subgraph api["FastAPI backend"]
        auth["Sessions, roles, audit"]
        ingest["Ingestion<br/>parse, validate, reject"]
        analytics["Dashboards, explorer"]
        assistant["Assistant<br/>SQL guard"]
    end

    assistant <-->|"question and table definitions"| llm["LLM provider<br/>mock, OpenAI-style, Anthropic"]

    ingest -->|"eventscope_rw"| ch
    auth -->|"eventscope_rw"| ch
    analytics -->|"eventscope_ro"| ch
    assistant -->|"eventscope_ai"| ch
    migrate["migrate job<br/>admin account"] --> ch

    subgraph ch["ClickHouse"]
        events[("analytics.events")] --> hourly[("events_hourly")]
        events --> revenue[("revenue_daily")]
        meta[("app.*<br/>users, views, schemas, imports, audit")]
    end
```

ClickHouse is on an internal Docker network without a route out. Only nginx publishes a port, on
127.0.0.1 by default.

## Repository structure

```
backend/
  app/
    api/         HTTP routes, permission checks
    services/    ingestion, dashboards, explorer, users, audit, event schemas
    ai/          providers, prompts, table catalog, SQL guard, explanations
    core/        settings, ClickHouse access, errors, logging
    cli/         migrate, seed, create_admin
  tests/         unit (no services needed) and integration (real ClickHouse)
  benchmarks/    repeatable benchmark
clickhouse/
  migrations/    versioned SQL
  config/        server settings
frontend/        React app, nginx configuration
sample_data/     small files to import, one with deliberate errors
scripts/         .env creation, sample files, smoke test
docs/
```

## Phases

| Phase | Result |
|---|---|
| 1. Foundation | Migrations, database accounts, sessions, roles, logs, audit |
| 2. Data in | Event schemas, JSON and CSV import, rejects, retention, sample data |
| 3. Data out | Dashboards, saved views, explorer, CSV export |
| 4. Assistant | Provider interface, mock mode, SQL guard, clarification |
| 5. Interface | All screens, for desktop and phone |
| 6. Proof | Tests, benchmark, CI, start from a clean checkout |

## How a question is answered

1. The provider turns the question into SQL, a clarification or a refusal. Its reply must match a
   strict schema.
2. The guard parses the SQL, checks it against the catalog, sets a row limit, and renders new SQL
   from the checked syntax tree.
3. The `eventscope_ai` account runs it under limits that ClickHouse enforces.
4. The explanation is written locally from the result. With `AI_SHARE_AGGREGATES=true`, small
   aggregated results go to the provider for this step.
5. Question, SQL and outcome are added to the audit log.

If an external model's SQL is refused or fails, it gets the reason and one more try.

## Decisions

**ClickHouse is the only database.** Users, saved views and imports live there as well, which keeps
operations simple. The price: ClickHouse has no unique constraints or transactions. Updates are
inserts into `ReplacingMergeTree` tables read with `FINAL`, and uniqueness of emails is checked in
one API process. For several API replicas or many user changes, move the `app` database to PostgreSQL.

**Synchronous endpoints in a thread pool.** The work is waiting for ClickHouse, and the driver's
synchronous client is thread-safe without sessions. One process handles about 40 requests at a time.

**Imports run inside the request.** Files are limited to 50 MB, so an import takes seconds. Larger
or continuous feeds need a queue in front, or ClickHouse's own Kafka and S3 integrations.

**Retries are safe.** Batch ids come from the idempotency key or the file content, and every chunk
has a deduplication token that ClickHouse applies to the table and its materialized views.

**The rollup is chosen per query.** `events_hourly` answers whole-hour ranges that only use its
dimensions. Everything else reads `events`. A test checks that both give the same numbers.

## Not included

Single sign-on, API keys for machines, alerting, scheduled reports, multi-tenancy, a ClickHouse
cluster, backups, and TLS termination.
