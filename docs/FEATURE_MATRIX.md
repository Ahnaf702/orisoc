# Feature matrix

What works, what works partly, and what is planned. Version 0.7.0. The [capability matrix](CAPABILITY_MATRIX.md) is the complete
record, with the evidence for each of its 303 entries. This page is the short form. How this differs from the version before is in the
[implementation inventory](IMPLEMENTATION_INVENTORY.md), and what was run in the [test report](TEST_REPORT.md).

| Status | Meaning |
|---|---|
| **Implemented** | Built, and covered by automated tests or by a check that is described |
| **Partial** | It works, with the gap that is named |
| **Planned** | Not built |

"Simulated" means that a stand-in written for the tests answered, and not the real product.

## New in 0.7.0

| Feature | Status | Remark |
|---|---|---|
| Obligations with decisions, versions and contradictions | Partial | 65 texts, of which 2 were read at their publisher. 37 have no clauses yet. **No bank has approved one.** |
| 62 controls for all obligations, findings, exceptions | Implemented | 44 measured by OriSOC, 18 by people |
| Duties to authorities, restricted referrals | Implemented | Nothing is ever sent |
| Audits, samples, working papers, outside auditors | Implemented | Nobody has been audited with it. 13 of 75 steps have no list in OriSOC. |
| Seal of the audit log and its checker | Implemented | The receiver ran on the same machine in our tests |
| 168 reports, designer, schedules, seven formats, two languages | Implemented | 10 are filled in part. The Bengali words were not reviewed by a native speaker. |
| Sentences of a model in reports | Implemented | **Simulated model only** |
| Boards with 14 kinds of widgets | Implemented | |
| Playbooks with a visual editor, twelve ready ones | Implemented | Actions against simulated systems only |
| MCP client and server | Implemented | The official library is real. **No provider was connected.** OAuth is not built. |
| Guided sources, templates for roles, contract of the API, long searches | Implemented | |
| Libraries for other languages made from the contract | Planned | The commands are documented and were not tried |

## New in 0.6.0

| Feature | Status | Remark |
|---|---|---|
| Payment events, protected references, 22 rules, completeness of a day | Implemented | Invented records. No system of a bank was connected. |
| Rights for a time, reviews, limits, compartments, exports with a second person | Implemented | |
| LDAP, SAML 2.0, passkeys | Implemented | OpenLDAP is real. The SAML provider and the passkeys are programs of the tests. |
| Holds, chain of custody, signed packages, archives with a lock | Implemented | SeaweedFS is real. WebHDFS was simulated. |
| Tests of controls, starts for SOC 2, role for auditors | Implemented | Nobody has been audited with it |
| Approval, limits and budgets for language models, eight workflows | Implemented | No real model was graded |
| Playbooks, tasks, duty, handovers | Implemented | Extended in 0.7.0 |
| Jira, ServiceNow, Fleet | Implemented | **Simulators only.** Off until you turn them on. |
| Boards, notebooks, joins, lists, impossible travel, sharing | Implemented | |
| Use and forecast | Partial | The forecast is for storage only |
| Automatic failover of PostgreSQL, a second site, shards, Kerberos, ETW, keys of a bank | Planned | Not built |

## Integrations

| Feature | Status | Remark |
|---|---|---|
| Catalog with search and filters by vendor, category, protocol, format and state | Implemented | 466 entries of 295 vendors: 29 tested, 173 limited, 263 generic, 1 planned. See the [vendor catalog](VENDOR_CATALOG.md). |
| Presets for vendor APIs | Partial | 39, all against simulated servers. No vendor account was available. |
| Encrypted credentials | Implemented | |
| Connection test, turn on and off, statistics, problems, last success | Implemented | |
| Universal web API input: sign-in, pages, time windows, mapping, limits, retries, validation | Implemented | With client certificates. No Kerberos: it needs a system library and a key distribution center to test. |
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
| SNMP traps | Implemented | Versions 1 and 2c, and version 3 with sign-in and encryption. Sent by the tests and by net-snmp, not by a device. |
| SNMP polling | Implemented | Versions 2c and 3, with net-snmp |
| Kafka, NATS JetStream | Implemented | Real servers |
| PostgreSQL, MariaDB, CockroachDB, Firebird, ClickHouse, SQLite | Implemented | Real servers |
| MySQL, SQL Server, Oracle | Partial | Built, never connected to a server |
| Files, NFS, FTP | Implemented | A mounted folder and a real FTP server. NFS itself not tested. |
| Elasticsearch, OpenSearch | Partial | Simulated |
| VMware vCenter and ESXi | Partial | VMware's simulator |
| Windows event log, Windows Event Collection, WMI | Partial | A script, or Fluent Bit, Winlogbeat, NXLog. Not run on Windows. |
| ETW | Planned | Needs a Windows computer to build and test |
| AWS, Azure, Microsoft 365, Google Cloud, Okta | Partial | Documented records and simulated servers |
| Data diodes | Partial | [Described](INTEGRATION_GUIDE.md#where-a-data-diode-is-in-between), not tested |
| 300 source types, 200 normalizers | Partial | 126 normalizers: 23 parsers and 103 profiles. The lines of 5 profiles come from running products, the others from documentation. |
| Versioned normalizers, own formats, normalization, time zones, raw events | Implemented | |
| Filter, tag, combine, forward, retention per source | Implemented | |
| Deduplication, backpressure, retry, disk spool | Implemented | |

## Detection

| Feature | Status | Remark |
|---|---|---|
| Threshold, signature, sequence, first-seen and state-based rules across sources | Implemented | Once a minute, urgent ones every 10 seconds. The delay is measured. |
| Late and historical events | Implemented | |
| Rule library with id, logic, fields, ATT&CK, guidance and tests | Implemented | |
| 800 rules | Partial | 337 rules with 725 tests |
| Validation, versions, coverage report | Implemented | |
| Coverage of today: live, weak, not running, no logs | Implemented | From the events of the last day |
| Urgent rules, alternatives in brackets, exceptions with an end | Implemented | |
| Proposals: comparison on past events, trial without alerts, second person, take back | Implemented | |
| Attack chains, related cases | Implemented | |
| Groups of similar events | Implemented | By the pattern of the text, without machine learning |
| Statistical baselines, first-time and peer analysis (UEBA) | Implemented | |
| Risk and confidence scores with reasons | Implemented | |
| Learning from the decisions of analysts | Partial | Proposes narrow exceptions from false positives, for a person to decide. Nothing changes by itself. |
| Sigma import | Partial | A [named part](DETECTION_RULE_GUIDE.md#import-sigma-rules) of the format. Other rules stay candidates with the reason. No public collection was imported. |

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
| Service levels with working hours, pauses and medians | Implemented | |
| Evidence package of a case, with and without names | Implemented | ZIP with checksums. No signature. |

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
| Policy per tenant, replaced names, free text kept inside, limits, log of requests | Implemented | Patterns do not find every name |
| Documents of the team as evidence, with rights and revisions | Implemented | |
| Fixed set of questions to compare models | Implemented | 24 questions, run without a large model |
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
| Vulnerability intelligence | Partial | Scanner results, and public lists compared with installed versions. The lists were read as records in their format, the services themselves were not asked. |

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
| Second factor with codes, recovery codes, sessions, fresh proof | Implemented | No passkeys |
| Single sign-on with OpenID Connect | Implemented | Against a provider written for the tests. No SAML, no LDAP. |
| Tokens for other systems | Implemented | |
| Messages by mail and webhook: routes, quiet times, retries, escalation | Implemented | A real mail dialog with TLS, against a server written for the tests |
| Test event through every stage, monitoring that sends without OriSOC | Implemented | |
| Quality of sources: lost fields, unread lines, volume, silence | Implemented | |
| Reports as PDF and CSV, on a schedule | Implemented | Notification by mail and webhook |
| Compliance | Partial | [Evidence behind controls](COMPLIANCE_GUIDE.md), with tests and samples, and a start for four frameworks. No statement that you comply. |
| Cold storage on S3 | Implemented | SeaweedFS |
| Cold storage on a second disk | Partial | The configuration exists. This variant was not run. |
| HDFS as a disk of ClickHouse | Planned | Current versions have no supported HDFS disk. Archived packages can go to HDFS. |
| Remote collectors over TLS | Implemented | |
| Several backends, standby detector | Implemented | On one server |
| Databases on two servers | Partial | [Built and tested on one computer](HIGH_AVAILABILITY.md). A person decides the failover of PostgreSQL. |
| Monitoring with Prometheus and Grafana | Implemented | |
| Encrypted backup and restore | Implemented | |
| Ansible on Ubuntu 22.04 and 24.04 | Implemented | In system containers. No physical or virtual machine. |
| Virtual appliance (OVA) for ESXi, Workstation and VirtualBox | Partial | Built, started twice and used in QEMU. Imported by VirtualBox 7.0, which could not start it here. Not imported into ESXi or Workstation. |
| arm64 | Partial | Should work, was never run |

## Milestones

The milestones of the enhancement request for version 0.4:

| Milestone | Status |
|---|---|
| 1. Platform audit and product name | Implemented |
| 2. Universal integration framework | Implemented |
| 3. Advanced detection and correlation | Implemented, with 337 of the 800 rules that are the long-term target |
| 4. AI-assisted SOC | Implemented. Hosted models were not tested. |
| 5. Unified SOC workspace | Implemented |
| 6. Documentation, testing and release | Implemented, except the first run of the pipeline on GitHub |

**Next steps**, in this order: real devices, accounts, an identity provider and a mail server; a test of the cluster on
three computers; a real rate for some days; more rules and normalizers from real samples; the
questions to computers and the tickets with real servers.
