# Architecture

Eventscope is one application with two kinds of data: security logs, and business and application events.
They share the database, the web app, the accounts, the assistant and the audit log.

```mermaid
flowchart LR
    devices["Servers, firewalls,<br/>network devices"] -->|"syslog: UDP, TCP, TLS"| collector
    agents["Agents, cloud forwarders,<br/>applications"] -->|"HTTPS, key per source"| nginx
    browser["Browser"] --> nginx["nginx<br/>TLS, static files"]
    nginx --> api

    collector["<b>collector</b><br/>frame, parse, normalize<br/>disk spool"]

    subgraph api["<b>backend</b> (FastAPI)"]
        intake["Log intake"]
        soc["Log search, alerts,<br/>summaries, reports"]
        analytics["Event import, dashboards,<br/>explorer"]
        assistant["Assistant<br/>SQL guard"]
    end

    detector["<b>detector</b><br/>rules, OpenCTI sync,<br/>notifications"]

    collector -->|"eventscope_ingest"| ch
    intake -->|"eventscope_ingest"| ch
    soc --> ch
    analytics --> ch
    assistant -->|"eventscope_ai"| ch
    detector <--> ch

    subgraph ch["<b>ClickHouse</b>"]
        security[("security_events")] --> hourly[("security_hourly<br/>source_activity")]
        events[("events")] --> rollups[("events_hourly<br/>revenue_daily")]
        app[("app.*: alerts, rules, sources,<br/>indicators, users, audit")]
    end

    soc <-.-> intel["OpenCTI, VirusTotal"]
    detector <-.-> intel
    detector -.-> hook["Webhook"]
    assistant <-.-> llm["Language model"]
```

Dotted lines are optional and off by default. ClickHouse is on an internal Docker network without a route
out. The collector, which strangers can reach, is on a network of its own and holds one database account
that can add events and read its configuration, nothing else.

## How a log becomes an alert

1. **Receive.** The collector splits the stream into messages and finds the log source by the sender's
   address. Messages wait in memory for at most a second, or until there are 5,000.
2. **Parse.** The envelope (time, host, program) comes off first. Then the source's parser, or the first
   one that recognizes the text, extracts fields. A parser that fails never loses the message: it is
   stored as text.
3. **Normalize.** Every parser fills the same fields. Users lose their domain, hosts become small letters,
   addresses get one spelling. That is what lets a rule join a firewall, a Linux server and Azure.
4. **Compare** with threat intelligence, in memory.
5. **Store.** Each batch has an id. If the answer of ClickHouse gets lost, the same batch is sent again and
   stored once. If ClickHouse is down, batches go to disk and are sent later, in order.
6. **Detect.** Once a minute, each rule becomes one query. ClickHouse groups the events, and the detector
   looks for the pattern in the groups with a sliding window.
7. **Alert.** More events of the same kind join the open alert. The alert keeps searches, not copies of
   events, so the evidence is always the log itself.

## Repository structure

```
backend/
  app/
    api/         HTTP routes, permission checks
    services/    ingestion, dashboards, explorer, users, audit, event schemas
    siem/        collector, parsers, search language, rules, engine, alerts,
                 threat intelligence, summaries, demo intrusion
    ai/          providers, prompts, table catalog, SQL guard, explanations
    core/        settings, ClickHouse access, errors, logging
    cli/         migrate, seed, create_admin
  tests/         unit (no services needed) and integration (real ClickHouse)
  benchmarks/    repeatable benchmarks
clickhouse/
  migrations/    versioned SQL
  config/        server settings
frontend/        React app, nginx configuration
ansible/         installation on Ubuntu Server, forwarding of Linux logs
agents/          examples for rsyslog, Fluent Bit and Vector
sample_data/     small files to import, one with deliberate errors
scripts/         .env creation, backup, restore, verification, smoke test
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
| 7. Collection | Collector, parsers, log sources, search |
| 8. Detection | Rules, alerts, threat intelligence, summaries |
| 9. Operation | Ansible, HTTPS, backup and restore, upgrade, guides |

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

## How an alert summary is written

1. Three fixed queries collect the evidence: what the events are, who is involved, and what else the main
   address, user or host did in the six hours around it.
2. Rules turn the results into text. With `AI_SHARE_ALERT_CONTEXT=true` and a language model, the model
   does it, after internal names were replaced. The names are put back in its answer.
3. Text, queries and results are stored together in the history of the alert.

## Decisions

**ClickHouse is the only database.** Users, saved views and imports live there as well, which keeps
operations simple. The price: ClickHouse has no unique constraints or transactions. Updates are
inserts into `ReplacingMergeTree` tables read with `FINAL`, and uniqueness of emails is checked in
one API process. For several API replicas or many user changes, move the `app` database to PostgreSQL.

**Its own collector instead of an existing agent.** Parsing in Python handles about 10,000 events a second on
two shared CPU cores, which Vector or Fluent Bit would beat. In return there is one place for parsing, one
language for all parsers, and custom formats that administrators change in the web app. High volumes can go
through Vector or Fluent Bit, which post batches over HTTPS.

**Detection by query, once a minute.** Rules see stored events, so they survive restarts, handle late logs,
and can be tested on the past. The price is a delay of up to a minute.

**Two tables for an alert.** Detection writes one, analysts the other, and a view joins them. Neither can
overwrite the other's change.

**Synchronous endpoints in a thread pool.** The work is waiting for ClickHouse, and the driver's
synchronous client is thread-safe without sessions. One process handles about 40 requests at a time.

**Imports run inside the request.** Files are limited to 50 MB, so an import takes seconds. Larger
or continuous feeds need a queue in front, or ClickHouse's own Kafka and S3 integrations.

**Retries are safe.** Batch ids come from the idempotency key or the file content, and every chunk
has a deduplication token that ClickHouse applies to the table and its materialized views.

**The rollup is chosen per query.** `events_hourly` answers whole-hour ranges that only use its
dimensions. Everything else reads `events`. A test checks that both give the same numbers.

## Not included

Single sign-on and a second factor, an agent of its own, response actions such as blocking an address,
Sigma import, connectors that call cloud APIs, multi-tenancy, a ClickHouse cluster or high availability,
real-time blocking, and scheduled reports by email.
