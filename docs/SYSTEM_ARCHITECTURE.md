# System architecture

- [Overview](#overview)
- [Components](#components)
- [How a log becomes an alert](#how-a-log-becomes-an-alert)
- [How an incident is worked on](#how-an-incident-is-worked-on)
- [How a question is answered](#how-a-question-is-answered)
- [Tenants](#tenants)
- [Storage](#storage)
- [Technology choices](#technology-choices)
- [Failures](#failures)
- [Repository structure](#repository-structure)

## Overview

OriSOC is a set of small services around two databases. ClickHouse holds everything that is written
once and searched often: events, alerts, indicators, audit records. PostgreSQL holds what people change
together: cases, assets, response actions, roles, inputs, credentials, attack chains, conversations.

```mermaid
flowchart LR
    devices["Servers, firewalls,<br/>network devices"] -->|"syslog, NetFlow, IPFIX,<br/>sFlow, SNMP traps"| collector
    agents["Agents, cloud forwarders,<br/>applications"] -->|"HTTPS, key per source"| nginx
    browser["Browser"] --> nginx["<b>nginx</b><br/>TLS, limits, static files"]
    nginx --> backend
    hooks["Webhooks,<br/>HTTP event collector"] -->|"HTTPS"| nginx
    pull["Vendor APIs, databases, SNMP,<br/>Kafka, NATS, files, FTP, VMware"] --> inputs

    collector["<b>collector</b><br/>parse, normalize, enrich,<br/>route, disk spool"]
    inputs["<b>inputs</b><br/>schedule, positions, retries"]
    backend["<b>backend</b><br/>API, search, cases,<br/>response, assistant"]
    detector["<b>detector</b><br/>rules, attack chains, behavior,<br/>intelligence sync, reports"]

    collector --> ch[("<b>ClickHouse</b><br/>events, alerts,<br/>indicators, audit")]
    inputs --> ch
    backend --> ch
    detector <--> ch
    backend <--> pg[("<b>PostgreSQL</b><br/>cases, assets, response,<br/>roles, inputs")]
    detector <--> pg
    inputs <--> pg
    ch -.-> cold[("Cold storage<br/>S3 or second disk")]

    inputs <-.-> taxii["TAXII, indicator lists, CMDB"]
    detector <-.-> octi["OpenCTI"]
    backend <-.-> vt["VirusTotal, OpenCTI"]
    backend <-.->|"policy, redaction, log"| llm["Language models,<br/>local or hosted"]
    backend -.->|"signed request,<br/>after approval"| soar["SOAR or EDR"]
    firewall["Firewall"] -.->|"downloads block list"| nginx
    prom["Prometheus, Grafana"] -.-> backend
```

Dotted lines are optional and off by default. OriSOC works without any of them, and without a
connection to the internet.

**Networks.** The databases are on an internal Docker network without a route out, and publish no port. The
collector, which strangers can reach, is on a network of its own. It holds one database account that can
add events and read its configuration, nothing else.

## Components

| Component | Service | Code |
|---|---|---|
| Core management and API | `backend` | `app/api`, `app/services` |
| Log collector | `collector`, `inputs` | `app/siem/collector.py`, `flows.py`, `inputs/`, `plugins.py` |
| Integration framework | `backend`, `inputs` | `integrations/`, `app/siem/catalog.py`, `integrations.py`, `app/services/credentials.py` |
| Event router | `collector`, `inputs`, `backend` | `app/siem/routing.py` |
| Normalization engine | the same | `normalizers/`, `app/siem/parsers`, `profiles.py`, `custom.py`, `pipeline.py`, `schema.py` |
| Correlation and detection engine | `detector` | `app/siem/engine.py`, `rulebook.py`, `chains.py`, `rules/` |
| Behavior analytics (UEBA, machine learning) | `detector` | `app/siem/behavior.py` |
| Threat intelligence engine | `detector`, `backend` | `app/siem/intel.py`, `retro.py` |
| Asset and vulnerability management | `backend`, `inputs` | `app/siem/assets.py`, `risk.py` |
| Hunting | `backend` | `app/siem/hunts.py`, `clusters.py`, `ioc.py` |
| Network analytics | `backend` | `app/siem/netflow_view.py` |
| Cases | `backend` | `app/siem/cases.py`, `investigation.py` |
| Response and automation | `backend` | `app/siem/response.py` |
| Reports and dashboards | `backend`, `detector` | `app/siem/reports.py`, `soc.py`, `posture.py` |
| Authentication and roles | `backend` | `app/services/users.py`, `roles.py`, `app/api/deps.py` |
| Tenants | all | `app/core/tenants.py`, `app/cli/tenants.py` |
| Storage and retention | `migrate`, ClickHouse | `clickhouse/`, `postgres/`, `app/cli/migrate.py` |
| Assistant | `backend` | `app/ai/soc/` |
| Gateway to language models | `backend` | `app/ai/gateway.py`, `providers.py` |
| Questions as SQL | `backend` | `app/ai/assistant.py`, `sql_guard.py` |
| Analyst console | nginx | `frontend/` |

They are modules of one Python package that run as five kinds of process. A process
of its own exists where something has to scale, fail or be protected separately, and nowhere else.

## How a log becomes an alert

```mermaid
sequenceDiagram
    participant D as Device
    participant C as Collector
    participant H as ClickHouse
    participant E as Detector
    participant A as Analyst
    D->>C: syslog line
    C->>C: find tenant and source, parse, normalize
    C->>C: compare with indicators, apply routing
    C->>H: batch with an id
    Note over C,H: ClickHouse is away: the batch waits on disk
    loop every minute
        E->>H: one query per rule
        H-->>E: groups of events
        E->>E: sliding window, sequence, first seen
        E->>H: alert with severity, risk and ATT&CK
        E->>E: join alerts into attack chains
    end
    E-->>A: webhook, dashboard
```

1. **Receive.** The collector splits the stream into messages and finds the tenant and the log source by
   the sender's address. Messages wait in memory for at most a second, or until there are 5,000.
2. **Parse.** The envelope (time, host, program) comes off first. Then the source's format, or the first
   one that recognizes the text, extracts fields. A format that fails never loses the message: it is
   stored as text. The original record is always kept.
3. **Normalize.** Every format fills the same fields. Users lose their domain, hosts become small letters,
   addresses get one spelling, times become UTC. That is what lets a rule join a firewall, a Linux
   server and Azure.
4. **Enrich and route.** Events are compared with all indicators in memory. Then the routing rules drop,
   tag, combine or forward them.
5. **Store.** Each batch has an id. If the answer of ClickHouse gets lost, the same batch is sent again and
   stored once. If ClickHouse is down, batches go to disk and are sent later, in order.
6. **Detect.** Once a minute, each rule becomes one query. ClickHouse groups the events, and the detector
   looks for the pattern in the groups. Rules whose kind of event did not arrive are skipped.
7. **Alert.** More events of the same kind join the open alert. The alert keeps searches, not copies of
   events, so the evidence is always the log itself. Its [risk](AI_ENGINE_DOCUMENTATION.md#risk-scores)
   grows with the importance of the asset, known vulnerabilities, intelligence and unusual behavior.

Once an hour, the [behavior analysis](AI_ENGINE_DOCUMENTATION.md#behavior-analysis) compares every user,
host and address with its own past and with its peers.

## How an incident is worked on

```mermaid
flowchart LR
    alert["Alert"] --> case["Case<br/>assignee, severity,<br/>evidence, notes"]
    case --> analysis["Analysis<br/>observations with event ids,<br/>hypotheses, next steps"]
    case --> request["Response action<br/>requested by an analyst"]
    request --> mode{"Mode"}
    mode -->|"simulation"| record["Recorded,<br/>nothing changed"]
    mode -->|"live"| approve["Approval by<br/>another person"]
    approve --> act["Block list or<br/>signed webhook"]
    act --> record2["Result and undo"]
    record --> audit[("Audit chain,<br/>append only")]
    record2 --> audit
    case --> report["Report as PDF and CSV"]
```

No arrow leads from the assistant to an action. Its answers are text for people, and the code that starts
actions does not read them.

## How a question is answered

```mermaid
sequenceDiagram
    participant A as Analyst
    participant S as Assistant
    participant T as Tools
    participant G as AI gateway
    participant M as Language model
    A->>S: question
    S->>S: fixed rules read period, names and intent
    opt the rules do not understand it
        S->>G: question and list of tools
        G->>G: policy, limits, redaction, log
        G->>M: request
        M-->>S: which tools to use
    end
    S->>T: calls, with the permissions of the analyst
    T-->>S: evidence with event ids, times and sources
    opt the policy allows it
        S->>G: evidence, with other names
        G->>M: request
        M-->>S: text
        S->>S: remove sentences without evidence
    end
    S-->>A: observed, may mean, next steps, evidence
```

The tools only read. A model never gets a way to the database, to settings or to actions: it can name a tool from a
list, and write text. All requests to models go through one gateway, `app/ai/gateway.py`, and a test checks that no
other module opens one.

## Tenants

A tenant is an organization with its own events, alerts, users, rules and cases.

| | How tenants are kept apart |
|---|---|
| ClickHouse | Each tenant has its own databases and its own four accounts. An account cannot name the database of another tenant. |
| PostgreSQL | Row-level security: each connection is set to one tenant, and the database itself hides the rows of all others. The application's account cannot switch it off. |
| Logs | The key of a source, or the sender's address, decides the tenant |
| API | The tenant comes from the signed-in user, never from the request |

Only administrators of the first tenant can open another one, and the audit log of that tenant records
it. `backend/tests/integration` holds the tests that try to get from one tenant into another.

## Storage

- **Hot.** Events are compressed, partitioned by week and sorted by type, hour and host. See the
  [data model](DATA_MODEL.md).
- **Cold.** After `COLD_STORAGE_AFTER_DAYS`, whole weeks move to S3-compatible storage or a second disk.
  Searches read both, and only touch cold storage when their period reaches into it.
- **Retention** is set per log source, and can be changed by a routing rule. ClickHouse deletes what is
  too old.
- **HDFS** is not built. Current versions of ClickHouse have no supported HDFS disk. S3 works.

## Technology choices

| Choice | Why, and what it costs |
|---|---|
| **ClickHouse** for events | Compresses logs to a fraction of their size and scans millions of rows a second on small machines. It has no transactions, so things that people change together are not in it. |
| **PostgreSQL** for cases, assets, roles, response | Transactions, unique constraints, row-level security. A second database to back up. |
| **Python, FastAPI, Pydantic** | One language for the API, parsers, rules and machine learning. The collector reaches about 8,600 events a second per process, which Rust or Go would beat. More collectors can run next to each other. |
| **scikit-learn**, no PyTorch | The behavior models are statistics and an isolation forest. They run on a CPU in seconds and can say why. A deep network would need labeled data and a GPU for answers that nobody can check. |
| **Language models as an adapter** | Any server with a `/chat/completions` interface, also a local one, or Anthropic. Without one, fixed rules read questions and write the texts, so nobody is forced to send data anywhere. |
| **A catalog and profiles in files** | `integrations/` and `normalizers/` can be read, reviewed and tested without Python. Expressions run in RE2, which cannot hang. |
| **No Redis** | Caches are small and live in each process. Sessions are signed tokens, and revoked ones are in ClickHouse. |
| **No event bus inside** | The collector's disk spool does what a queue would do here: nothing is lost while the database is away. Kafka and NATS JetStream are supported as [inputs](CONNECTOR_CATALOG.md#inputs), for sites that have one. |
| **Detection by query, once a minute** | Rules see stored events, so they survive restarts, handle late logs, and can be tested on the past. The price is a delay of up to a minute, or of 10 seconds for rules marked as urgent. |
| **nginx, unprivileged** | TLS, request limits and static files without root |
| **React, TypeScript, no component library** | The console needs few parts, and each one is accessible and small. No fonts or scripts come from other servers. |
| **Docker Compose** | One file, one server, easy to understand. For two servers there is an [optional cluster](HIGH_AVAILABILITY.md) of the databases. |
| **Ansible** | Works over SSH without an agent, and shows with `--check` what it would change |
| **Prometheus, Grafana** | Optional. They watch the platform, not the security events. |

## Failures

| What fails | What happens |
|---|---|
| ClickHouse | Collectors and inputs keep working and write to disk. The web app shows an error until it is back. |
| PostgreSQL | Logs are still collected and stored. Cases, assets and sign-in of custom roles wait. |
| A detector | With two of them, the standby takes over. After an outage, rules look back up to 24 hours. |
| A backend | With two of them, nginx uses the other. Agents repeat what was not confirmed. |
| The central server, seen from a remote collector | Its logs wait on its own disk, 1 GB by default |
| The disk | The monitoring warns at 85%. When it is full, new events wait in the spool, and are then lost. |
| OpenCTI, VirusTotal, language model | Their part is missing, everything else goes on. Texts are written by fixed rules. |

The [deployment guide](DEPLOYMENT_GUIDE.md) shows how to spread the services over servers, and what is not
available yet.

## Repository structure

```
ansible/         installation on Ubuntu Server: inventory, playbooks, roles
agents/          examples for rsyslog, Fluent Bit and Vector, and a script for Windows
backend/
  app/
    api/         HTTP routes and permission checks
    ai/          gateway to language models, assistant and its tools, SQL guard
    siem/        collection, parsers, rules, behavior, intelligence, cases, response
    services/    event analytics, users, roles, audit
    core/        settings, databases, tenants, errors, logging
    cli/         migrate, seed, create_admin, tenants
  benchmarks/    repeatable benchmarks
  tests/         unit (no services needed) and integration (real databases)
  tools/         generates the API reference, the rule catalog and the vendor catalog
clickhouse/      migrations and server settings
docs/
frontend/        React app and nginx configuration
integrations/    catalog of products, and presets for their APIs
monitoring/      Prometheus rules with tests, Grafana dashboard
normalizers/     profiles of log formats with sample lines
plugins/         your own parsers and inputs in Python
postgres/        migrations
rules/           detection rules by topic, ATT&CK techniques
sample_data/     small files to import
scripts/         settings, backup, restore, checks, demonstration
docker-compose.yml and variants for HTTPS, cold storage, remote collectors, a local model
```
