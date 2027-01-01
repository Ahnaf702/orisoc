# Implementation inventory

**Version 0.5.0 and later** have their own record: the [capability matrix](CAPABILITY_MATRIX.md) lists each entry once, what
it does, how far it was checked and what is missing. Its last part maps each requirement of the requests for 0.5, 0.6 and 0.7
to the entries that answer it. [Audits and reports](AUDIT_AND_REPORT_COVERAGE.md) have a row each. The [test report](TEST_REPORT.md) holds the results. This page is the history of
version 0.4.0.

The audit that was made before the work on version 0.4.0 began, and what became of each point. It compares the
requirements of the enhancement request with the code of version 0.3.0, which was called Vigitara. The present state of
each feature is in the [feature matrix](FEATURE_MATRIX.md).

- [Existed and stayed](#existed-and-stayed)
- [Existed partly, and was extended](#existed-partly-and-was-extended)
- [Was missing, and was built](#was-missing-and-was-built)
- [Overlaps](#overlaps)
- [Not built, or not reached](#not-built-or-not-reached)
- [Dependencies and migration](#dependencies-and-migration)

## Existed and stayed

These modules did what the request asks for. Nothing was built a second time.

| Requirement | Module |
|---|---|
| Collection: syslog over UDP, TCP and TLS, HTTPS, NetFlow 5 and 9, IPFIX, sFlow, SNMP traps | `app/siem/collector.py`, `app/siem/flows.py` |
| Backpressure, disk spool, deduplication, batches | `app/siem/collector.py`, `app/siem/pipeline.py` |
| Common event schema with the original record | `app/siem/schema.py`, table `security_events` |
| Routing: drop, tag, combine, forward, retention | `app/siem/routing.py` |
| Threshold, frequency, sequence, time window, sums, first seen, cross-source rules | `app/siem/detections.py` |
| Rule format with tests, guidance, ATT&CK and versions | `app/siem/rulebook.py`, `rules/` |
| Indicators: matching on arrival and in the past, OpenCTI, VirusTotal, TAXII | `app/siem/intel.py` |
| Baselines, peers, first-time activity (UEBA), risk scores with reasons | `app/siem/behavior.py`, `app/siem/risk.py` |
| Alerts, cases, evidence, timelines, escalation | `app/siem/alerts.py`, `app/siem/cases.py` |
| Response in simulation, with approval, undo and an audit chain | `app/siem/response.py` |
| Hunting, network page, assets, reports, posture | `app/siem/hunts.py`, `network.py`, `assets.py`, `posture.py` |
| Sign-in, roles, tenants, audit log | `app/api/deps.py`, `app/services/`, row-level security in PostgreSQL |
| Cold storage, monitoring, encrypted backup, Compose, Ansible | `docker-compose*.yml`, `scripts/`, `ansible/` |

## Existed partly, and was extended

| Requirement | In 0.3.0 | Added |
|---|---|---|
| Name | Vigitara | OriSOC everywhere, with aliases for old settings, headers and keys |
| Database inputs | PostgreSQL, MySQL, MariaDB | SQLite, SQL Server, Oracle, CockroachDB, Firebird, ClickHouse, in the same input |
| Web API input | A list with a fixed token | OAuth 2, basic and query sign-in, five kinds of pages, time windows, field mapping, rate limits, retries, validation |
| Windows Event Collection | Through a forwarder | A script for Windows, also for WMI |
| Formats | 19 parsers and formats of your own | A registry with versions, and 103 profiles that extend the parsers |
| Secrets of inputs | Files on the server | Encrypted credentials in the console. The files still work. |
| Input status | An error text | Statistics, problems by kind, last success, delay, connection test |
| Rules | 119 with 248 tests | 315 with 671 tests |
| Correlation | Related alerts by value | Attack chains across stages, related cases |
| Language model | One, from `.env` | Several with a fallback order, a policy for each tenant, limits, a log of every request |
| Questions in plain English | A translator to SQL | The assistant with tools. The translator is now one of them. |

## Was missing, and was built

| Requirement | Built |
|---|---|
| Integration catalog with search and filters | `integrations/catalog.csv` with 466 entries, `app/siem/catalog.py`, the page Integrations |
| Presets for vendor APIs | `integrations/presets.yml`, 39 APIs |
| Webhooks with signatures, HTTP event collector | `app/api/logs.py` |
| SNMP polling | `app/siem/inputs/infrastructure.py` |
| State-based detection | The rule kind "Something is missing" (`absence`) |
| Clustering of similar events | `app/siem/clusters.py`, Hunting |
| Attack chains | `app/siem/chains.py`, the page Attack chains |
| Indicators in the text of a report | `app/siem/ioc.py`, Hunting |
| AI SOC Assistant with evidence | `app/ai/soc/`, the page Assistant |
| AI governance | `app/ai/gateway.py`, the page AI settings |
| Plugins for own parsers and inputs | `app/siem/plugins.py`, `plugins/` |
| A model on the same server | `docker-compose.local-ai.yml` |

## Overlaps

| Asked for twice | Decision |
|---|---|
| Frequency, time-window, aggregation and threshold rules | One kind of rule, "Threshold", that counts, counts different values, or sums |
| Malicious address, domain, URL and hash detection, known malware indicators | One match against indicators on arrival |
| Known attack patterns and rule-based detection | Rules with the number 1 are signatures |
| Universal JSON API connector and universal REST connector | One input, "Web API with JSON" |
| Custom transport adapters and custom connectors | Plugins |
| Natural-language searches in hunting and in the assistant | The assistant. Hunting got the views that need no language. |
| Alert explanation, incident summary, investigation help | They existed as buttons on alerts and cases. The assistant uses the same modules. |
| A second integration status page | The page Log sources stays for sources. The page Integrations shows all of them together. |

## Not built, or not reached

| Requirement | State | Why |
|---|---|---|
| 800 rules | 315 | Each rule has tests that must pass. Hundreds of untested rules would only look like more. |
| 300 source types with own handling, 200 normalizers | 466 catalog entries, but 123 normalizers | The rest connects through shared formats. Real samples are needed for more. |
| 350 integrations | 466 entries, of which 29 were tested with real software, and 263 are generic | No access to commercial products |
| Native NFS, Kinesis, Pub/Sub, RabbitMQ, MQTT | Through a mount or a forwarder | Good programs for this exist |
| Kerberos and mutual TLS for inputs | Not built | |
| SNMP version 3 traps | Not built. Polling knows version 3. | |
| Data diodes | Described, not tested | Hardware |

## Dependencies and migration

- **New packages** in the backend: drivers for SQL Server, Oracle and Firebird, `cryptography` for credentials, and
  an SNMP library. All are pinned with hashes in `backend/requirements.lock`.
- **New secret**: `CREDENTIALS_KEY`. `scripts/init-env.sh` and Ansible create it. Without it, stored credentials cannot
  be opened, so it is part of the encrypted backup.
- **Databases**: ClickHouse migration `0009`, and PostgreSQL migration `0002`. They only add tables and columns.
- **New names**: containers, volumes, the database `orisoc`, the folder `/etc/orisoc` and the command `orisoc`.
  Because volumes have other names, an old installation moves by backup and restore, or with the playbook. See
  [Upgrades](UPGRADING.md#from-03-vigitara).
- **What still answers to the old name**: settings that begin with `vigitara_` in Ansible, headers that begin with
  `X-Vigitara-`, and keys of log sources that begin with `vgt_`.
