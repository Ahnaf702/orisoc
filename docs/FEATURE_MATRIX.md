# Feature matrix

What works, what works partly, and what is planned. Version 0.4.0. How this differs from the version before is in the
[implementation inventory](IMPLEMENTATION_INVENTORY.md), and what was run in the [test report](TEST_REPORT.md).

| Status | Meaning |
|---|---|
| **Implemented** | Built, and covered by automated tests or by a check that is described |
| **Partial** | It works, with the gap that is named |
| **Planned** | Not built |

"Simulated" means that a stand-in written for the tests answered, and not the real product.

## Integrations

| Feature | Status | Remark |
|---|---|---|
| Catalog with search and filters by vendor, category, protocol, format and state | Implemented | 466 entries of 295 vendors: 29 tested, 173 limited, 263 generic, 1 planned. See the [vendor catalog](VENDOR_CATALOG.md). |
| Presets for vendor APIs | Partial | 39, all against simulated servers. No vendor account was available. |
| Encrypted credentials | Implemented | |
| Connection test, turn on and off, statistics, problems, last success | Implemented | |
| Universal web API input: sign-in, pages, time windows, mapping, limits, retries, validation | Implemented | No Kerberos, no client certificates |
| Webhooks with signatures | Implemented | Simulated senders |
| HTTP event collector | Implemented | Without acknowledgements |
| Plugins for parsers and inputs | Implemented | |

## Collection

| Feature | Status | Remark |
|---|---|---|
| Syslog over UDP, TCP, TLS | Implemented | |
| HTTPS intake with a key per source | Implemented | |
| JSON, XML, CSV, CEF, LEEF, key=value, expressions, SQL rows, plain text | Implemented | |
| NetFlow 5 and 9, IPFIX, sFlow 5 | Implemented | With packets built by the tests, not from a real router |
| SNMP traps | Partial | Versions 1 and 2c. No version 3. |
| SNMP polling | Implemented | Versions 2c and 3, with net-snmp |
| Kafka, NATS JetStream | Implemented | Real servers |
| PostgreSQL, MariaDB, CockroachDB, Firebird, ClickHouse, SQLite | Implemented | Real servers |
| MySQL, SQL Server, Oracle | Partial | Built, never connected to a server |
| Files, NFS, FTP | Implemented | A mounted folder and a real FTP server. NFS itself not tested. |
| Elasticsearch, OpenSearch | Partial | Simulated |
| VMware vCenter and ESXi | Partial | VMware's simulator |
| Windows event log, Windows Event Collection, WMI | Partial | A script, or Fluent Bit, Winlogbeat, NXLog. Not run on Windows. |
| ETW | Planned | |
| AWS, Azure, Microsoft 365, Google Cloud, Okta | Partial | Documented records and simulated servers |
| Data diodes | Partial | [Described](INTEGRATION_GUIDE.md#where-a-data-diode-is-in-between), not tested |
| 300 source types, 200 normalizers | Partial | 123 normalizers: 20 parsers and 103 profiles. The lines of 5 profiles come from running products, the others from documentation. |
| Versioned normalizers, own formats, normalization, time zones, raw events | Implemented | |
| Filter, tag, combine, forward, retention per source | Implemented | |
| Deduplication, backpressure, retry, disk spool | Implemented | |

## Detection

| Feature | Status | Remark |
|---|---|---|
| Threshold, signature, sequence, first-seen and state-based rules across sources | Implemented | Once a minute, not within a second |
| Late and historical events | Implemented | |
| Rule library with id, logic, fields, ATT&CK, guidance and tests | Implemented | |
| 800 rules | Partial | 315 rules with 671 tests |
| Validation, versions, coverage report | Implemented | |
| Attack chains, related cases | Implemented | |
| Groups of similar events | Implemented | By the pattern of the text, without machine learning |
| Statistical baselines, first-time and peer analysis (UEBA) | Implemented | |
| Risk and confidence scores with reasons | Implemented | |
| Learning from the decisions of analysts | Planned | |
| Sigma import | Planned | |

## Investigation

| Feature | Status | Remark |
|---|---|---|
| Log search, histogram, value counts, export | Implemented | |
| Query builder, history, saved searches, templates | Implemented | |
| Rolling windows, timeline, rare values, connections | Implemented | |
| Live events | Implemented | Refreshes every few seconds |
| Search across hot and cold storage | Implemented | |
| Network page: traffic, scans, protocols, relations | Implemented | |
| Cases with evidence, notes, timeline, escalation, history | Implemented | |

## Assistant

| Feature | Status | Remark |
|---|---|---|
| Questions in plain English, with evidence: event ids, times, sources | Implemented | English. Fixed rules know the usual questions of a SOC. |
| Search, alerts, cases, timelines, affected systems, techniques, indicators, users, assets, hunting, rules, posture, briefings | Implemented | 26 tools |
| Facts apart from hypotheses, check of what a model writes | Implemented | |
| Several language models, fallback, own settings for each | Implemented | |
| OpenAI-compatible servers | Partial | llama.cpp with a small model, and simulated errors. No hosted service. |
| Anthropic | Partial | Simulated |
| Quality of the answers of large models | Partial | Not measured |
| Policy per tenant, replaced names, limits, log of requests | Implemented | |
| Model on the same server, without the internet | Implemented | `docker-compose.local-ai.yml` |

## Threat intelligence

| Feature | Status | Remark |
|---|---|---|
| Indicator lists, expiry, score, origin | Implemented | |
| Match on arrival, and 30 days back | Implemented | |
| STIX/TAXII 2.1, web lists | Partial | Simulated |
| OpenCTI | Partial | Its published schema and simulated answers |
| VirusTotal | Partial | Simulated answers |
| Threat actors, campaigns | Partial | Shown from OpenCTI. No knowledge base of its own. |
| Vulnerability intelligence | Partial | From imported scanner results. No feed of CVEs. |

## Assets and response

| Feature | Status | Remark |
|---|---|---|
| Inventory of IT and OT, software, owners, importance, groups, dependencies, history | Implemented | |
| Discovery from logs and flows | Implemented | No active scan |
| CMDB | Partial | Generic JSON API, simulated |
| Response actions in simulation, with undo and audit chain | Implemented | |
| Block lists for firewalls, escalation, notification | Implemented | Not downloaded by a real firewall |
| Isolation, accounts, sessions, programs | Partial | Through a signed webhook to your SOAR or EDR. No product was connected. |

## Platform

| Feature | Status | Remark |
|---|---|---|
| Tenants with own data, users, limits and rules | Implemented | |
| Roles, custom roles, audit log | Implemented | |
| Single sign-on, second factor | Planned | |
| Reports as PDF and CSV, on a schedule | Implemented | Notification by webhook, no email |
| Compliance report | Partial | Evidence from the platform, not mapped to a standard |
| Cold storage on S3 | Implemented | SeaweedFS |
| Cold storage on a second disk | Partial | The configuration exists. This variant was not run. |
| HDFS | Planned | |
| Remote collectors over TLS | Implemented | |
| Several backends, standby detector | Implemented | On one server |
| ClickHouse cluster, PostgreSQL failover | Planned | |
| Monitoring with Prometheus and Grafana | Implemented | |
| Encrypted backup and restore | Implemented | |
| Ansible on Ubuntu 22.04 and 24.04 | Implemented | In system containers. No physical or virtual machine. |
| Virtual appliance (OVA) for ESXi, Workstation and VirtualBox | Partial | Built, started twice and used in QEMU. Imported by VirtualBox 7.0, which could not start it here. Not imported into ESXi or Workstation. |
| arm64 | Partial | Should work, was never run |

## Milestones

The milestones of the enhancement request for this version:

| Milestone | Status |
|---|---|
| 1. Platform audit and product name | Implemented |
| 2. Universal integration framework | Implemented |
| 3. Advanced detection and correlation | Implemented, with 315 of the 800 rules that are the long-term target |
| 4. AI-assisted SOC | Implemented. Hosted models were not tested. |
| 5. Unified SOC workspace | Implemented |
| 6. Documentation, testing and release | Implemented, except the first run of the pipeline on GitHub |

**Next steps**, in this order: real devices and accounts for the most used integrations; single sign-on with a second
factor; more rules and normalizers; replicated databases; Sigma import.
