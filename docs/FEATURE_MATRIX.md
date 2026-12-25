# Feature matrix

What works, what works partly, and what is planned. Version 0.3.0.

| Status | Meaning |
|---|---|
| **Implemented** | Built, and covered by automated tests or by a check that is described |
| **Partial** | It works, with the gap that is named |
| **Planned** | Not built |

"Simulated" means that a stand-in written for the tests answered, and not the real product.

## Collection

| Feature | Status | Remark |
|---|---|---|
| Syslog over UDP, TCP, TLS | Implemented | |
| HTTPS intake with a key per source | Implemented | |
| JSON, XML, CSV, CEF, LEEF, key=value, plain text | Implemented | |
| NetFlow 5 and 9, IPFIX, sFlow 5 | Implemented | With packets built by the tests, not from a real router |
| SNMP traps | Partial | Versions 1 and 2c. No version 3, and no polling. |
| Kafka, NATS JetStream | Implemented | Real servers |
| SQL databases | Partial | PostgreSQL tested, MySQL and MariaDB not. No Oracle or SQL Server. |
| Files, NFS, FTP | Implemented | A mounted folder and a real FTP server. NFS itself not tested. |
| Elasticsearch, OpenSearch | Partial | Simulated |
| VMware vCenter and ESXi | Partial | VMware's simulator |
| Windows event log, Windows Event Collection | Partial | Through Fluent Bit, Winlogbeat or NXLog. Not run on Windows. |
| WMI, ETW | Planned | Needs an agent of its own on Windows |
| AWS, Azure, Microsoft 365, Google Cloud, Okta | Partial | Formats with documented records. A forwarder has to fetch the logs. No account was available. |
| 300 source types, 200 formats | Partial | 19 formats for about 60 kinds of product, 11 inputs, and formats of your own |
| Parsing, normalization, time zones, raw events | Implemented | |
| Filter, tag, combine, forward, retention per source | Implemented | |
| Deduplication, backpressure, retry, disk spool | Implemented | |

## Detection

| Feature | Status | Remark |
|---|---|---|
| Threshold, signature, sequence, first-seen rules across sources | Implemented | Once a minute, not within a second |
| Late and historical events | Implemented | |
| Rule library with id, logic, ATT&CK, guidance and tests | Implemented | |
| 800 rules | Partial | 119 rules with 248 tests |
| Validation, versions, coverage report | Implemented | |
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
| Questions in plain English | Partial | Fixed rules know common questions. More with a language model. |
| Alert, case, account, asset and indicator analysis | Implemented | |
| Observations with event ids, apart from hypotheses | Implemented | |
| Investigation and executive reports | Implemented | |
| Language model, local or hosted | Partial | Simulated answers of both interfaces. No real model was connected. |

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
| arm64 | Partial | Should work, was never run |

## Milestones

| Milestone | Status |
|---|---|
| 1. Architecture and foundation | Implemented |
| 2. Core SIEM | Implemented |
| 3. SOC workspace | Implemented |
| 4. AI and advanced detection | Implemented |
| 5. Threat intelligence and integrations | Partial: adapters are built, real services are untested |
| 6. Enterprise features | Partial: tenants, cold storage and remote collectors yes, database clusters no |
| 7. Ubuntu and Ansible | Implemented |
| 8. Testing and release | Implemented, except the first run of the pipeline on GitHub |

**Next steps**, in this order: single sign-on with a second factor; one real device of each kind and its
sample logs; replicated databases; more rules and formats; Sigma import.
