# Capability matrix

What OriSOC 0.6.0 does, what it does not do, and how far each statement was checked. This document is written from [capabilities.yml](capabilities.yml), which also names owners, rights, settings, migrations and the way back for each entry. `python -m tools.capabilities` checks it, and so does the pipeline.

Evidence of 2027-01-01: One virtual machine with 8 processors, ClickHouse 26.8, PostgreSQL 18, Docker. No product of another company, no bank, no second computer. Details are in the [test report](TEST_REPORT.md).

| Total | Entries |
|---|---|
| Capabilities | 253 |
| Implemented | 189 |
| Partial | 58 |
| Not built | 5 |
| Not applicable | 1 |
| Only with simulators | 28 |
| With real software in containers | 17 |
| Live | 0 |
| Off until somebody turns them on | 6 |
| Waiting for settings | 38 |

**Three questions, three answers.** *Built*: does the behavior exist? *Checked*: with what? A simulator is a program that we wrote from public documents, so a real product can still answer in another way. *Active*: does it do something without you?

Entries 01.01 to 22.10 have the numbers of the checklist of version 0.5.0. Later ones are new behavior. Something that the checklist already had was extended under its old number, so nothing is counted twice.

## What was asked for, and where it is

| Nr. | Requirement | State | Entries | Tests of its own |
|---|---|---|---|---|
| 1.1 | Reconcile the baseline and the 220 entries | Implemented | 27.05 |  |
| 1.2 | One register with a generated view and a check in the pipeline | Implemented | 27.05 |  |
| 2A.1 | Register, approve and limit an endpoint for models | Implemented | 26.01, 26.02, 16.04 |  |
| 2A.2 | API formats, checks of answers, streaming, embeddings | Partial | 26.04, 26.08, 20.09 |  |
| 2A.3 | Approved destinations only | Implemented | 26.03 |  |
| 2A.4 | Routing by purpose, retries and fallback | Implemented | 26.01, 26.04 |  |
| 2A.5 | Record of each call | Implemented | 26.05 |  |
| 2B.1 | Approval by tenant, use, destination and kind of data | Implemented | 26.01 |  |
| 2B.2 | A minimal package with stand-ins for names | Implemented | 16.07, 20.09 |  |
| 2B.3 | Telemetry and answers are data, tools are checked | Implemented | 20.07, 20.08 |  |
| 2C.1 | Alert triage | Implemented | 26.06, 20.04 |  |
| 2C.2 | Investigation | Implemented | 26.06, 12.03 |  |
| 2C.3 | Threat hunting | Implemented | 26.06, 11.08 |  |
| 2C.4 | Detection engineering with examples | Partial | 26.06, 20.05, 10.09 |  |
| 2C.5 | Case handling | Implemented | 26.06 |  |
| 2C.6 | Response guidance | Implemented | 26.06 |  |
| 2C.7 | Intelligence and exposure | Implemented | 26.06 |  |
| 2C.8 | Management reporting | Implemented | 26.06 |  |
| 2C.9 | Checked structure, citations and abstention | Implemented | 26.06 |  |
| 2C.10 | Library with expiry and revocation | Implemented | 20.06 |  |
| 2C.11 | Corrections, and grading before a new model is used | Partial | 26.07, 20.10 |  |
| 3.1 | SAML, LDAP and passkeys | Implemented | 16.01 |  |
| 3.2 | Rights for sources and fields everywhere | Implemented | 16.03 |  |
| 3.3 | Automatic failover with fencing | Partial | 18.06 |  |
| 3.4 | Several collectors and console nodes | Partial | 18.05, 18.06 |  |
| 3.5 | Recovery at a second site | Not built | 18.07 |  |
| 3.6 | Shards | Partial | 18.05 |  |
| 3.7 | One scheduler for each job | Implemented | 18.11 |  |
| 3.8 | Playbooks | Implemented | 14.03, 14.06 |  |
| 3.9 | Questions to endpoints | Implemented | 12.08 |  |
| 3.10 | Service desks | Implemented | 13.09 |  |
| 3.11 | Duty, tasks and handovers | Partial | 13.04, 13.06 |  |
| 3.12 | Changes of many alerts | Implemented | 13.01 |  |
| 3.13 | Kerberos | Partial | 02.06 |  |
| 3.14 | Windows ETW | Partial | 02.03 |  |
| 3.15 | Object storage as a source | Implemented | 02.09 |  |
| 3.16 | Filtering at the edge | Partial | 03.07, 03.05 |  |
| 3.17 | Holds, archives and HDFS | Implemented | 05.08, 05.09 |  |
| 3.18 | Signed manifests and an independent check | Implemented | 25.05 |  |
| 3.19 | Lists that rules write | Implemented | 08.07 |  |
| 3.20 | Impossible travel | Implemented | 09.06 |  |
| 3.21 | Notebooks, joins and expressions | Implemented | 11.09, 11.05, 11.01 |  |
| 3.22 | Sharing of indicators | Implemented | 07.10 |  |
| 3.23 | Boards for security data | Implemented | 15.02 |  |
| 3.24 | Portal, delegation, usage and oversight | Partial | 17.04, 17.05, 17.08, 17.09 |  |
| 3.25 | Forecasts | Partial | 05.03, 19.10 |  |
| 3.26 | Targets for content | Partial | 10.11 |  |
| 4.1 | Payment events and protected references | Implemented | 23.01, 23.02 |  |
| 4.2 | Detections for payments | Implemented | 23.03 |  |
| 4.3 | Completeness | Implemented | 23.04, 23.05 |  |
| 4.4 | Governance of privileged access | Implemented | 24.01, 24.02, 24.03, 22.04, 16.09 |  |
| 4.5 | Keys of the bank, regions, compartments, exports | Partial | 24.06, 26.01, 24.05, 24.04 |  |
| 4.6 | Secure delivery and drift | Implemented | 27.01, 27.02, 27.04 |  |
| 4.7 | Overload, and exercises for losses | Partial | 03.08, 18.04, 18.07 |  |
| 5.1 | Controls with owner, population, sample and result | Implemented | 15.06, 25.01 |  |
| 5.2 | Evidence of changes | Partial | 25.06 |  |
| 5.3 | Evidence of monitoring, availability and privacy | Partial | 25.01, 15.05, 18.04 |  |
| 5.4 | Third parties | Implemented | 25.04 |  |
| 5.5 | Auditor and signed bundle | Implemented | 25.02, 25.03 |  |
| 6.1 | Real clients, contract tests and a live check | Implemented | 27.03, 13.09, 12.08, 05.08 |  |
| 7.1 | Scenario 1: change of rights before an approval | Implemented | 23.03, 17.01 | [test_1_the_case_names_the_right_people_and_no_other_tenant](../backend/tests/integration/test_acceptance.py) |
| 7.2 | Scenario 2: nothing leaks to a model | Implemented | 16.07, 20.08, 26.01 | [test_privacy.py](../backend/tests/unit/test_privacy.py), [test_a_revoked_approval_stops_the_second_attempt](../backend/tests/integration/test_ai_governance.py), [test_a_model_writes_and_the_server_checks](../backend/tests/integration/test_workflows.py) |
| 7.3 | Scenario 3: a model fails | Implemented | 26.04 | [test_3_everything_else_goes_on_when_the_model_fails](../backend/tests/integration/test_acceptance.py) |
| 7.4 | Scenario 4: a lost field | Implemented | 23.05 | [test_a_lost_mandatory_field_is_told_once_with_the_rules_that_need_it](../backend/tests/integration/test_banking.py) |
| 7.5 | Scenario 5: the same thing twice | Implemented | 03.09, 14.03, 13.09 | [test_5_the_same_batch_twice](../backend/tests/integration/test_acceptance.py), [test_a_run_from_start_to_end](../backend/tests/integration/test_work.py), [test_a_ticket_in_doubt_is_not_made_twice](../backend/tests/integration/test_work.py) |
| 7.6 | Scenario 6: a hold, a restore and a check | Implemented | 05.09, 25.05, 18.03 | [test_a_hold_outlives_the_events](../backend/tests/integration/test_holds.py), [test_a_package_can_be_checked_without_orisoc](../backend/tests/integration/test_holds.py), [test_an_auditor_needs_an_engagement](../backend/tests/integration/test_access.py) |
| 7.7 | Scenario 7: a collector, a node and a site fail | Partial | 18.06, 18.07 | [test.py](../high-availability/test.py) |
| 7.8 | Performance over days | Partial | 19.07 |  |
| 7.9 | Pilot and assessment | Not built | 27.06 |  |
| 7.10 | Guides, examples and reports | Implemented | 27.05 |  |

## 01 Telemetry sources and coverage

Owner: Collection. Way back: Remove the log source. Stored events stay.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 01.01 | Windows activity | Implemented | Simulator | Yes | parsers/windows.py, test_siem_parsers | Never run on a Windows computer. PowerShell script blocks are kept, not analyzed. | [windows.py](../backend/app/siem/parsers/windows.py), [test_siem_parsers.py](../backend/tests/unit/test_siem_parsers.py) |
| 01.02 | Linux and Unix | Implemented | Real software | Yes | parsers/linux.py, rules for sudo, sshd and auditd | Records of a real Ubuntu, not of every distribution | [linux.py](../backend/app/siem/parsers/linux.py) |
| 01.03 | Identity services | Implemented | Simulator | Yes | Okta, Entra ID, Duo and others in parsers/cloud.py and normalizers | No account of a provider was available | [cloud.py](../backend/app/siem/parsers/cloud.py) |
| 01.04 | Network controls | Implemented | Simulator | Yes | normalizers/firewalls.yml, parsers/network.py | Lines from documentation, no device | [firewalls.yml](../normalizers/firewalls.yml), [network.py](../backend/app/siem/parsers/network.py) |
| 01.05 | Network services | Partial | Own tests | Yes | DNS and DHCP lines are read | No table of address leases over time |  |
| 01.06 | Applications | Implemented | Simulator | Yes | parsers/applications.py, normalizers/databases.yml | Request ids are kept in fields, and not joined | [applications.py](../backend/app/siem/parsers/applications.py), [databases.yml](../normalizers/databases.yml) |
| 01.07 | Cloud services | Implemented | Simulator | Yes | CloudTrail, Google Cloud, Microsoft cloud | Documented records, no cloud account |  |
| 01.08 | Workloads | Implemented | Simulator | Yes | Kubernetes audit, VMware simulator, container rules | Serverless only through cloud logs |  |
| 01.09 | Security tools | Implemented | Simulator | Yes | normalizers/endpoint_and_threats.yml | No product was connected | [endpoint_and_threats.yml](../normalizers/endpoint_and_threats.yml) |
| 01.10 | Specialized data | Implemented | Simulator | Yes | rules/industrial.yml, door systems as an example plugin | Synthetic records only | [industrial.yml](../rules/industrial.yml) |

## 02 Collection methods and connectors

Owner: Collection. Way back: Turn the input off. Its place is kept.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 02.01 | Syslog delivery | Implemented | Own tests | Yes | collector.py, test_siem | UDP, TCP and TLS, a long message is cut at 64 kB | [collector.py](../backend/app/siem/collector.py), [test_siem.py](../backend/tests/integration/test_siem.py) |
| 02.02 | Event formats | Implemented | Own tests | Yes | parsers/generic.py, custom.py, xml_records.py |  | [generic.py](../backend/app/siem/parsers/generic.py), [custom.py](../backend/app/siem/custom.py), [xml_records.py](../backend/app/siem/xml_records.py) |
| 02.03 | Windows delivery | Partial | Own tests | Yes | scripts for Windows, Fluent Bit, NXLog and Winlogbeat formats | Not run on Windows. ETW is not built: it needs a Windows computer to build and test. |  |
| 02.04 | File collection | Implemented | Own tests | Yes | inputs/files.py | Joined lines only where the format names a start | [files.py](../backend/app/siem/inputs/files.py) |
| 02.05 | Remote polling | Implemented | Real software | Needs setup | inputs/databases.py, SNMP polling with net-snmp | MySQL, SQL Server and Oracle never answered | [databases.py](../backend/app/siem/inputs/databases.py) |
| 02.06 | APIs and hooks | Partial | Own tests | Yes | Client certificates: inputs/web.py, test_client_certificates against a TLS server that asks for one | Kerberos is not built. It needs a system library and a key distribution center to test. | [web.py](../backend/app/siem/inputs/web.py), [test_client_certificates.py](../backend/tests/unit/test_client_certificates.py) |
| 02.07 | Event brokers | Implemented | Real software | Needs setup | Kafka and NATS with real servers | No cloud event hub |  |
| 02.08 | Flows and traps | Implemented | Real software | Needs setup | SNMP version 3 traps: snmp_v3.py, test_snmp_v3 with packets of pysnmp | No real router or switch | [snmp_v3.py](../backend/app/siem/snmp_v3.py), [test_snmp_v3.py](../backend/tests/unit/test_snmp_v3.py) |
| 02.09 | Object and batch **(0.6)** | Implemented | Real software | Needs setup | Folder and FTP inputs, and object storage over the S3 protocol with a remembered place, gzip and no gaps when files arrive late | Tested with SeaweedFS, not with a cloud account. No manifests. | [storage.py](../backend/app/siem/inputs/storage.py), [object_storage.py](../backend/app/siem/object_storage.py), [test_logs_in_object_storage](../backend/tests/integration/test_holds.py) |
| 02.10 | Connector kit | Implemented | Own tests | Needs setup | plugins.py, HTTP input, own parsers |  | [plugins.py](../backend/app/siem/plugins.py) |

## 03 Reliable delivery and routing

Owner: Collection. Way back: Turn the rule or setting off and restart the collector.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 03.01 | Collector fleet | Partial | Own tests | Yes | Remote collectors with heartbeats and versions | No central rollout of settings |  |
| 03.02 | Local buffering | Implemented | Real software | Yes | Disk spool with a limit, metrics |  |  |
| 03.03 | Recovery | Implemented | Own tests | Yes | Batch numbers, test_no_events_are_lost |  |  |
| 03.04 | Protected links | Implemented | Own tests | Yes | TLS with client certificates for syslog |  |  |
| 03.05 | Filtering | Implemented | Own tests | Yes | routing.py |  | [routing.py](../backend/app/siem/routing.py) |
| 03.06 | Route and copy | Implemented | Own tests | Yes | routing.py, tenants by sender and key |  | [routing.py](../backend/app/siem/routing.py) |
| 03.07 | Edge processing **(0.6)** | Partial | Nothing |  | A remote collector parses, protects payment data and applies the routing rules before anything leaves the branch | One set of rules for all collectors, no count of filtered records for each one | [collector.py](../backend/app/siem/collector.py), [protect.py](../backend/app/siem/protect.py), [test_nothing_forbidden_waits_on_the_disk](../backend/tests/unit/test_overload.py) |
| 03.08 | Burst control **(0.6)** | Implemented | Own tests | Needs setup | Limits per tenant, and room for senders that matter most: others are left out first, and every one that is left out is counted | Measured with a short test, not under load for days | [collector.py](../backend/app/siem/collector.py), [test_important_senders_keep_their_room](../backend/tests/unit/test_overload.py) |
| 03.09 | Duplicates | Implemented | Own tests | Yes | Batch tokens, clusters, suppression |  |  |
| 03.10 | Rejected events | Partial | Own tests | Yes | Nothing is dropped: failed lines are stored with their state | No reprocessing of stored lines after a parser was repaired |  |

## 04 Parsing, normalization and data quality

Owner: Collection. Way back: Set the parser of the source back. The original records stay.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 04.01 | Source identity | Implemented | Own tests | Yes | Source, type, parser and collector with each event |  |  |
| 04.02 | Field extraction | Implemented | Own tests | Yes | json_path.py, custom.py |  | [json_path.py](../backend/app/siem/json_path.py), [custom.py](../backend/app/siem/custom.py) |
| 04.03 | Common schema | Implemented | Own tests | Yes | schema.py, one search across sources |  | [schema.py](../backend/app/siem/schema.py) |
| 04.04 | Time handling | Implemented | Own tests | Yes | Time zone per source, event and arrival time |  |  |
| 04.05 | Types and units | Partial | Own tests | Yes | Typed columns | An absent number is stored as 0 |  |
| 04.06 | Raw evidence | Implemented | Own tests | Yes | The original record is kept with each event |  |  |
| 04.07 | Schema timing | Partial | Own tests | Yes | Parsing on arrival, versions of parsers | Older events keep their old fields |  |
| 04.08 | Interoperability | Partial | Own tests | Yes | Own schema, reads ECS and part of OCSF | No export in an open schema |  |
| 04.09 | Parser tests | Implemented | Own tests | Yes | One sample per parser and profile | Few localized and oversized ones |  |
| 04.10 | Drift monitoring | Implemented | Own tests | Yes | quality.py, test_delivery: a lost field is told once, and its return | New event types are not told | [quality.py](../backend/app/siem/quality.py), [test_delivery.py](../backend/tests/integration/test_delivery.py) |

## 05 Storage, retention and evidence

Owner: Platform. Way back: Set the retention back. What expired is only in backups.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 05.01 | Storage engine | Implemented | Own tests | Yes | ClickHouse, partitions by week |  |  |
| 05.02 | Retention policy | Implemented | Own tests | Yes | Retention per source, by event time |  |  |
| 05.03 | Capacity control **(0.6)** | Partial | Own tests | Yes | Disk space, an alert, and a forecast of the storage with a range | Queues, queries and use of models are shown, and not forecast | [usage.py](../backend/app/siem/usage.py), [test_a_forecast_says_when_it_does_not_know](../backend/tests/integration/test_insight.py) |
| 05.04 | Protection | Partial | Own tests | Yes | Encrypted backups, encrypted credentials | Data at rest needs an encrypted disk |  |
| 05.05 | Storage tiers | Partial | Real software | Needs setup | Cold storage on S3 with SeaweedFS | The second disk was run in no test of this release. ClickHouse has no supported HDFS disk: archives can go to HDFS, see 05.08. |  |
| 05.06 | Archive recovery | Partial | Own tests | Yes | Restore of a backup | No restore of a time window beside the live data |  |
| 05.07 | Data lake | Partial | Own tests | Yes | Search across hot and cold | No open table format |  |
| 05.08 | Write protection **(0.6)** | Implemented | Real software | Needs setup | Signed packages in object storage with a lock that the storage enforces, and to HDFS | Tested with SeaweedFS and a simulator of WebHDFS. Whether a lock holds against its owner is for the storage to guarantee. | [holds.py](../backend/app/siem/holds.py), [object_storage.py](../backend/app/siem/object_storage.py), [evidence.py](../backend/app/api/evidence.py), [test_an_archive_that_nobody_can_change](../backend/tests/integration/test_holds.py), [test_hdfs_in_two_steps](../backend/tests/integration/test_holds.py) |
| 05.09 | Evidence hold **(0.6)** | Implemented | Own tests | Yes | Holds copy matching events, also those that arrive later, and outlive the retention. Two people release them. |  | [holds.py](../backend/app/siem/holds.py), [evidence.py](../backend/app/api/evidence.py), [test_a_hold_outlives_the_events](../backend/tests/integration/test_holds.py), [test_changes_of_held_events_show](../backend/tests/integration/test_holds.py) |
| 05.10 | End of life | Partial | Own tests | Yes | Expiry by ClickHouse, removal of a tenant | Backups are not cleaned of single records |  |

## 06 Asset, identity and exposure context

Owner: Security operations. Way back: Delete the record. Events are not changed.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 06.01 | Asset inventory | Implemented | Own tests | Yes | assets.py |  | [assets.py](../backend/app/siem/assets.py) |
| 06.02 | Business context | Implemented | Own tests | Yes | Importance, environment, groups |  |  |
| 06.03 | Identity profiles | Partial | Own tests | Yes | Users with their domain | No merge of aliases |  |
| 06.04 | Network zones | Partial | Own tests | Yes | Direction from private addresses | No own zones |  |
| 06.05 | Discovery | Implemented | Own tests | Yes | Discovery from logs, SNMP inventory |  |  |
| 06.06 | Historical mapping | Not built | Nothing |  | Address and host at the time of the event only | No table of leases |  |
| 06.07 | Asset database | Implemented | Simulator | Needs setup | inputs/feeds.py cmdb | Simulated server | [feeds.py](../backend/app/siem/inputs/feeds.py) |
| 06.08 | Exposure data | Implemented | Own tests | Needs setup | vulnerabilities.py, test_vulnerabilities: affected, fixed, unknown, withdrawn | Invented records. The public list was not reachable from the test environment. | [vulnerabilities.py](../backend/app/siem/vulnerabilities.py), [test_vulnerabilities.py](../backend/tests/integration/test_vulnerabilities.py) |
| 06.09 | Entity graph | Partial | Own tests | Yes | Dependencies of assets, relation graph of events | No permissions |  |
| 06.10 | Context quality | Partial | Own tests | Yes | Unconfirmed assets, history | No merge or split |  |

## 07 Threat intelligence and enrichment

Owner: Security operations. Way back: Turn the feed or connection off.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 07.01 | Reference lists **(0.6)** | Implemented | Own tests | Yes | Indicator lists, and lists of any value with an end, an origin and a history |  | [lists.py](../backend/app/siem/lists.py), [test_lists_that_rules_read_and_fill](../backend/tests/integration/test_banking.py) |
| 07.02 | Indicator types | Implemented | Own tests | Yes | intel.py, ioc.py |  | [intel.py](../backend/app/siem/intel.py), [ioc.py](../backend/app/siem/ioc.py) |
| 07.03 | Provenance | Implemented | Own tests | Yes | Source, score, validity |  |  |
| 07.04 | Feed ingestion | Implemented | Simulator | Needs setup | TAXII 2.1, OpenCTI, lists | Simulated servers |  |
| 07.05 | Feed hygiene | Partial | Own tests | Yes | Expiry, one entry per value | A stale feed is shown, and not told |  |
| 07.06 | Matching stage | Implemented | Own tests | Yes | On arrival and in searches |  |  |
| 07.07 | Historical match | Implemented | Own tests | Yes | retro.py |  | [retro.py](../backend/app/siem/retro.py) |
| 07.08 | External lookups | Implemented | Simulator | Needs setup | VirusTotal | Simulated. No passive DNS, no WHOIS. |  |
| 07.09 | Threat context | Partial | Own tests | Needs setup | From OpenCTI | No knowledge base of its own |  |
| 07.10 | Sharing **(0.6)** | Implemented | Own tests | Off | Indicators for named recipients as a STIX 2.1 feed, with origin, license, TLP marking, end and recall. A second person releases each one. | No partner has read the feed yet. TLP is written as a statement marking. | [sharing.py](../backend/app/siem/sharing.py), [insight.py](../backend/app/api/insight.py), [test_indicators_for_others](../backend/tests/integration/test_insight.py), [test_a_value_cannot_leave_its_pattern](../backend/tests/integration/test_insight.py) |

## 08 Detection rules and correlation

Owner: Detection engineering. Way back: Turn the rule off, or restore an earlier revision.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 08.01 | Single event | Implemented | Own tests | Yes | query.py with alternatives in brackets, matcher.py |  | [query.py](../backend/app/siem/query.py), [matcher.py](../backend/app/siem/matcher.py) |
| 08.02 | Thresholds | Implemented | Own tests | Yes | sliding_threshold, tests below, at and above |  |  |
| 08.03 | Ordered sequence | Implemented | Own tests | Yes | match_sequence |  |  |
| 08.04 | Cross-source join | Implemented | Own tests | Yes | Sequences across sources with a different field per step |  |  |
| 08.05 | Scheduling | Implemented | Own tests | Yes | engine.run_urgent, test_live_coverage: five alerts within 10 s, none twice | Not measured under a long mixed load | [test_live_coverage.py](../backend/tests/integration/test_live_coverage.py) |
| 08.06 | Missing event | Implemented | Own tests | Yes | Absence rules |  |  |
| 08.07 | Stateful lists **(0.6)** | Implemented | Own tests |  | Rules ask for members of a list (user:@name) and fill lists. An entry counts from the moment it was added, so a comparison with the past gives the same result again. |  | [lists.py](../backend/app/siem/lists.py), [query.py](../backend/app/siem/query.py), [test_lists_that_rules_read_and_fill](../backend/tests/integration/test_banking.py) |
| 08.08 | Rule chaining | Implemented | Own tests | Yes | chains.py |  | [chains.py](../backend/app/siem/chains.py) |
| 08.09 | Window logic | Partial | Own tests | Yes | Sliding windows, late events | No session windows |  |
| 08.10 | Historical runs | Implemented | Own tests | Yes | proposals.compare, trial without alerts |  |  |

## 09 Behavior analytics and risk scoring

Owner: Detection engineering. Way back: Turn the analysis off. Scores are calculated again from events.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 09.01 | Priority model | Implemented | Own tests | Yes | risk.py |  | [risk.py](../backend/app/siem/risk.py) |
| 09.02 | Individual baseline | Implemented | Own tests | Yes | behavior.py |  | [behavior.py](../backend/app/siem/behavior.py) |
| 09.03 | Peer comparison | Implemented | Own tests | Yes | Outliers among peers | Peers come from behavior, not from a directory |  |
| 09.04 | First observation | Implemented | Own tests | Yes | first_seen rules, behavior |  |  |
| 09.05 | Time series | Partial | Own tests | Yes | Baselines by day and hour | No model of seasons |  |
| 09.06 | Location analysis **(0.6)** | Implemented | Own tests | Needs setup | Sign-ins from two places that are too far apart, with the accuracy of both places, trusted networks, VPN exits and sessions at the same time | OriSOC has no table of places. Without yours nothing is detected. | [travel.py](../backend/app/siem/travel.py), [test_impossible_travel](../backend/tests/unit/test_banking.py), [test_impossible_travel](../backend/tests/integration/test_banking.py) |
| 09.07 | Risk accumulation | Partial | Own tests | Yes | Scores with reasons and caps | No decay by a policy |  |
| 09.08 | Entity links | Partial | Own tests | Yes | Chains with reasons | Only what is named here exists |  |
| 09.09 | Model lifecycle | Partial | Own tests | Yes | Fixed statistics with settings | Nothing is trained |  |
| 09.10 | Explanations | Implemented | Own tests | Yes | Usual range, value, reasons |  |  |

## 10 Detection engineering and coverage

Owner: Detection engineering. Way back: Restore an earlier revision of the rule.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 10.01 | Content library | Implemented | Own tests | Yes | rules/, integrations/, normalizers/ |  |  |
| 10.02 | Rule authoring | Implemented | Own tests | Yes | Editor with a preview |  |  |
| 10.03 | Rule metadata | Implemented | Own tests | Yes | Rule fields | An owner only for exceptions |  |
| 10.04 | Tuning | Implemented | Own tests | Yes | Exceptions with reason, owner and end; maintenance periods |  |  |
| 10.05 | ATT&CK mapping | Implemented | Own tests | Yes | health.py: mapped, on, fed, evaluated, tested, weak |  | [health.py](../backend/app/siem/health.py) |
| 10.06 | Portable content | Implemented | Own tests | Yes | sigma.py, test_sigma, test_proposals | Rules of the tests are our own. The support table is in the rule guide. | [sigma.py](../backend/app/siem/sigma.py), [test_sigma.py](../backend/tests/unit/test_sigma.py), [test_proposals.py](../backend/tests/integration/test_proposals.py) |
| 10.07 | Detection as code | Partial | Own tests | Yes | Rules in files with tests in the pipeline; revisions and approvals in the platform | No sync from a repository |  |
| 10.08 | Regression tests | Implemented | Own tests | Yes | 671 examples, comparison on past events |  |  |
| 10.09 | Release process | Implemented | Own tests | Yes | Proposal, trial, approval, rollback | A trial is silent. No rollout to a part of the sources. |  |
| 10.10 | Effectiveness | Implemented | Own tests | Yes | health.py, alerts in 7 days, failures |  | [health.py](../backend/app/siem/health.py) |
| 10.11 | Targets for content **(0.6)** | Partial | Own tests | Yes | 337 rules with 725 examples, 126 normalizers | The targets of the order are 800 rules, 200 normalizers and 300 integrations. Renamed copies were not counted, and none were made. | [rules](../rules), [normalizers](../normalizers), [integrations](../integrations), [test_rules.py](../backend/tests/unit/test_rules.py), [test_profiles.py](../backend/tests/unit/test_profiles.py) |

## 11 Search and threat hunting

Owner: Security operations. Way back: Nothing is changed by a search.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 11.01 | Search modes **(0.6)** | Implemented | Own tests | Yes | Text, fields, wildcards, lists, and RE2 expressions, which cannot run away |  | [query.py](../backend/app/siem/query.py), [test_siem_logic.py](../backend/tests/unit/test_siem_logic.py) |
| 11.02 | Query language | Partial | Own tests | Yes | Search language, counts, buckets, questions as SQL | No calculations in the search language |  |
| 11.03 | Drill-down | Implemented | Own tests | Yes | Links keep time and filter |  |  |
| 11.04 | Saved searches | Partial | Own tests | Yes | Saved and shared searches | No schedule |  |
| 11.05 | Advanced joins **(0.6)** | Implemented | Own tests | Yes | Sequences, absence, and two searches joined by a field, with a limit on each side that is named when it was reached |  | [boards.py](../backend/app/siem/boards.py), [test_two_searches_compared](../backend/tests/integration/test_insight.py) |
| 11.06 | Search in place | Partial | Own tests | Yes | Hot and cold in one search | No remote clusters |  |
| 11.07 | Live analysis | Implemented | Own tests | Yes | Live page |  |  |
| 11.08 | Hunt workspace **(0.6)** | Implemented | Own tests | Yes | Hunting page, templates, and notebooks with a question, a period and a conclusion |  | [hunts.py](../backend/app/siem/hunts.py), [boards.py](../backend/app/siem/boards.py), [test_a_notebook_keeps_its_results](../backend/tests/integration/test_insight.py) |
| 11.09 | Notebooks **(0.6)** | Implemented | Own tests | Yes | Notes, searches, counts and joins in one document. Each result has its time, its person and a sum. |  | [boards.py](../backend/app/siem/boards.py), [test_a_notebook_keeps_its_results](../backend/tests/integration/test_insight.py) |
| 11.10 | Query controls | Partial | Own tests | Yes | Limits for time, rows and memory, quotas | No button to cancel |  |

## 12 Investigation and forensic evidence

Owner: Security operations. Way back: Nothing to undo: these parts read.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 12.01 | Alert evidence | Implemented | Own tests | Yes | Alert page; packages name the revision of the rule |  |  |
| 12.02 | Entity pivot | Implemented | Own tests | Yes | investigation.py |  | [investigation.py](../backend/app/siem/investigation.py) |
| 12.03 | Timeline | Implemented | Own tests | Yes | Case timeline |  |  |
| 12.04 | Scope analysis | Implemented | Own tests | Yes | Affected systems |  |  |
| 12.05 | Relationship view | Implemented | Own tests | Yes | Relation graph |  |  |
| 12.06 | Endpoint detail | Partial | Own tests | Yes | Processes with parents | No tree across hosts, no snapshots |  |
| 12.07 | Network detail | Partial | Own tests | Yes | Flows and DNS | Packets made by tests. No packet capture. |  |
| 12.08 | Live investigation **(0.6)** | Implemented | Simulator | Off | Nine fixed questions that read and change nothing, asked with osquery over the documented API of Fleet | No Fleet server and no computer was asked | [endpoints.py](../backend/app/siem/endpoints.py), [outside.py](../backend/app/siem/outside.py), [test_a_question_to_a_computer](../backend/tests/integration/test_work.py), [test_values_never_become_sql](../backend/tests/integration/test_work.py) |
| 12.09 | Evidence custody **(0.6)** | Implemented | Own tests | Yes | Hashes, and a log of custody in which each step carries the sum of the one before it |  | [evidence.py](../backend/app/siem/evidence.py), [holds.py](../backend/app/siem/holds.py), [test_changes_of_held_events_show](../backend/tests/integration/test_holds.py) |
| 12.10 | Investigation export | Implemented | Own tests | Yes | test_governance: the package is checked with its sums, and redacted |  | [test_governance.py](../backend/tests/integration/test_governance.py) |

## 13 Alert triage and case management

Owner: Security operations. Way back: Each change of a case is in its history and can be set back by hand.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 13.01 | Analyst queue **(0.6)** | Implemented | Own tests | Yes | Filters, risk order, and one change of up to 500 alerts with a result for each |  | [alerts.py](../backend/app/siem/alerts.py), [work.py](../backend/app/api/work.py), [test_many_alerts_at_once](../backend/tests/integration/test_work.py) |
| 13.02 | Alert grouping | Implemented | Own tests | Yes | Suppression, clusters, chains |  |  |
| 13.03 | Case creation | Implemented | Own tests | Yes | cases.py |  | [cases.py](../backend/app/siem/cases.py) |
| 13.04 | Routing **(0.6)** | Implemented | Own tests | Needs setup | Routes by severity and owner, escalation, and rosters: a message can go to whoever is on duty |  | [delivery.py](../backend/app/siem/delivery.py), [casework.py](../backend/app/siem/casework.py), [test_who_is_on_duty](../backend/tests/integration/test_work.py) |
| 13.05 | Status workflow | Implemented | Own tests | Yes | Steps with times |  |  |
| 13.06 | Collaboration **(0.6)** | Partial | Own tests | Yes | Notes, evidence, tasks with an end, and handovers that the next person accepts | No files in a case | [casework.py](../backend/app/siem/casework.py), [test_tasks_and_a_handover](../backend/tests/integration/test_work.py) |
| 13.07 | Service targets | Implemented | Own tests | Yes | service_levels.py: pause, handover, reopening, holidays, clock change |  | [service_levels.py](../backend/app/siem/service_levels.py) |
| 13.08 | Related cases | Implemented | Own tests | Yes | Related cases with reasons | No parent and child |  |
| 13.09 | Ticket exchange **(0.6)** | Implemented | Simulator | Off | Tickets in Jira and ServiceNow: state and comments in both directions, no echo of our own changes, and a person decides in a conflict | Only simulators of the documented interfaces answered | [desks.py](../backend/app/siem/desks.py), [outside.py](../backend/app/siem/outside.py), [test_a_ticket_and_its_case](../backend/tests/integration/test_work.py), [test_a_ticket_in_doubt_is_not_made_twice](../backend/tests/integration/test_work.py) |
| 13.10 | Lessons learned | Implemented | Own tests | Yes | proposals.suggest from closed alerts |  |  |

## 14 Automation and response

Owner: Security operations. Way back: RESPONSE_MODE=simulation stops every real action.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 14.01 | Notifications | Implemented | Real software | Needs setup | delivery.py with a real SMTP dialog over TLS, Alertmanager configuration checked | No real mail provider or chat | [delivery.py](../backend/app/siem/delivery.py) |
| 14.02 | Response guides | Implemented | Own tests | Yes | Guidance in each rule, runbooks |  |  |
| 14.03 | Workflow engine **(0.6)** | Implemented | Own tests | Needs setup | Playbooks with versions, branches, questions, waits, callbacks, undo and one switch that stops all. A second person puts one into use, and real actions still wait for an approval. | Steps can only go forward, so there are no loops | [playbooks.py](../backend/app/siem/playbooks.py), [work.py](../backend/app/api/work.py), [test_a_run_from_start_to_end](../backend/tests/integration/test_work.py), [test_stop_and_undo](../backend/tests/integration/test_work.py) |
| 14.04 | Approval gates | Implemented | Own tests | Yes | response.py |  | [response.py](../backend/app/siem/response.py) |
| 14.05 | Execution safety | Implemented | Own tests | Yes | Protected targets, simulation is the default |  |  |
| 14.06 | Failure handling **(0.6)** | Implemented | Own tests | Yes | Retries, results, time limits, a way for failures, and undo of what a stopped playbook did |  | [response.py](../backend/app/siem/response.py), [playbooks.py](../backend/app/siem/playbooks.py), [test_stop_and_undo](../backend/tests/integration/test_work.py) |
| 14.07 | Endpoint action | Implemented | Simulator | Needs setup | Signed webhook | No endpoint product |  |
| 14.08 | Identity action | Implemented | Simulator | Needs setup | Signed webhook | No identity service |  |
| 14.09 | Network and mail | Implemented | Simulator | Needs setup | Block lists with an end | No firewall read them |  |
| 14.10 | Run history | Implemented | Own tests | Yes | Audit chain with hashes |  |  |

## 15 Dashboards, reporting and audit evidence

Owner: Governance. Way back: Delete the report, schedule or control.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 15.01 | Operational views | Implemented | Own tests | Yes | Overview |  |  |
| 15.02 | Interactive views **(0.6)** | Implemented | Own tests | Yes | Charts, tables, the map of techniques, and boards of your own about security events. Each person sees the figures with the own rights. |  | [boards.py](../backend/app/siem/boards.py), [test_a_dashboard_about_security](../backend/tests/integration/test_insight.py) |
| 15.03 | Scheduled reports | Implemented | Own tests | Yes | Reports tell by mail; the link asks for a sign-in |  |  |
| 15.04 | Exports | Implemented | Own tests | Yes | CSV, PDF, JSON |  |  |
| 15.05 | Audit trail | Implemented | Own tests | Yes | Audit log |  |  |
| 15.06 | Control mapping **(0.6)** | Implemented | Own tests | Needs setup | PCI DSS, ISO/IEC 27001, NIST CSF, 34 starts for SOC 2, and own ones, with risk, frequency and procedure | The mapping is a start. Your control owners decide. The text of the criteria belongs to its publisher. | [controls.py](../backend/app/siem/controls.py), [test_governance.py](../backend/tests/integration/test_governance.py), [test_a_test_of_a_control](../backend/tests/integration/test_assurance.py) |
| 15.07 | Evidence packs | Implemented | Own tests | Yes | Evidence package | For cases. Reports are kept as files. |  |
| 15.08 | Service metrics | Implemented | Own tests | Yes | Report of service levels with counts and missing times |  |  |
| 15.09 | Detection quality | Partial | Own tests | Yes | Rule states, harmless and confirmed alerts in proposals | No page with rates |  |
| 15.10 | Executive trends | Partial | Own tests | Yes | Executive report | No corrective actions |  |

## 16 Platform security and data privacy

Owner: Platform. Way back: Set the policy back under Admin, Sign-in. Emergency accounts keep working.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 16.01 | Authentication **(0.6)** | Implemented | Real software | Needs setup | Passwords, second factor, OpenID Connect, a directory over LDAP, SAML 2.0 and passkeys | OpenLDAP answered. The SAML provider and the passkeys of the tests are programs of ours. No Active Directory, no commercial provider. | [sso.py](../backend/app/services/sso.py), [directory.py](../backend/app/services/directory.py), [saml.py](../backend/app/services/saml.py), [test_identity.py](../backend/tests/integration/test_identity.py), [test_sign_in.py](../backend/tests/integration/test_sign_in.py) |
| 16.02 | Role separation | Implemented | Own tests | Yes | Roles, own roles |  |  |
| 16.03 | Data scope **(0.6)** | Implemented | Own tests | Needs setup | Limits for log sources and fields, in searches, exports, counts, suggestions and expressions. What is made from all logs is closed for people with a limit. | They cannot use alerts, dashboards, reports and the assistant at all | [access.py](../backend/app/services/access.py), [test_somebody_sees_only_some_sources](../backend/tests/integration/test_access.py), [test_hidden_fields_cannot_be_read_or_guessed](../backend/tests/integration/test_access.py) |
| 16.04 | Secret handling | Implemented | Own tests | Yes | credentials.py |  | [credentials.py](../backend/app/services/credentials.py) |
| 16.05 | System audit | Implemented | Own tests | Yes | Audit log | The copy elsewhere has to be set up |  |
| 16.06 | Hardening | Implemented | Own tests | Yes | Hardening guide, scans in the pipeline |  |  |
| 16.07 | Field protection | Implemented | Own tests | Yes | ai/privacy.py, test_privacy | Views for people show all fields | [privacy.py](../backend/app/ai/privacy.py), [test_privacy.py](../backend/tests/unit/test_privacy.py) |
| 16.08 | Data boundaries **(0.6)** | Partial | Own tests | Yes | Policy for language models, approvals with a kind of data, and a log of what left | No register for each kind of data |  |
| 16.09 | Session controls | Implemented | Own tests | Yes | Idle time, end of sessions, fresh proof for wide changes | No limits by device |  |
| 16.10 | Tamper alerts | Implemented | Own tests | Yes | self_watch.py |  | [self_watch.py](../backend/app/siem/self_watch.py) |

## 17 Multi-tenancy and managed security services

Owner: Platform. Way back: Suspend the tenant. Its data stays.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 17.01 | Tenant boundary | Implemented | Own tests | Yes | test_tenants, row security |  | [test_tenants.py](../backend/tests/integration/test_tenants.py) |
| 17.02 | Source assignment | Implemented | Own tests | Yes | By key and sender | Unknown senders go to the first tenant |  |
| 17.03 | Overlapping data | Implemented | Own tests | Yes | Own databases per tenant |  |  |
| 17.04 | Delegated roles **(0.6)** | Implemented | Own tests | Yes | Administrators per tenant, and grants for people of the provider | No delegation of a part of a tenant | [usage.py](../backend/app/siem/usage.py), [test_the_provider_asks_before_a_visit](../backend/tests/integration/test_tenants.py) |
| 17.05 | Provider console **(0.6)** | Partial | Own tests | Yes | Switch of the tenant. A tenant can ask for a grant with a reason and an end before each visit. | No view across tenants | [usage.py](../backend/app/siem/usage.py), [test_the_provider_asks_before_a_visit](../backend/tests/integration/test_tenants.py) |
| 17.06 | Shared content | Partial | Own tests | Yes | One library, own changes stay | Only what is named here exists |  |
| 17.07 | Service quotas | Partial | Own tests | Yes | Events per second | No storage quota |  |
| 17.08 | Customer portal **(0.6)** | Partial | Own tests | Yes | A page with figures, service and visits of the provider, for the role viewer | No address and no look of its own | [insight.py](../backend/app/api/insight.py), [test_usage_counts_once](../backend/tests/integration/test_insight.py) |
| 17.09 | Usage accounting **(0.6)** | Implemented | Own tests | Yes | Events, bytes, alerts, cases, searches and use of models for each day and tenant | No invoices and no prices for storage | [usage.py](../backend/app/siem/usage.py), [test_usage_counts_once](../backend/tests/integration/test_insight.py) |
| 17.10 | Tenant lifecycle | Partial | Own tests | Yes | Create, suspend, delete by command | No export at the end |  |

## 18 Deployment, scaling and recovery

Owner: Platform. Way back: ansible/playbooks/rollback.yml, see docs/UPGRADING.md

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 18.01 | Deployment model | Partial | Own tests | Yes | Compose, Ansible, appliance | See 18.03 and the test report for what ran on what |  |
| 18.02 | Component design | Implemented | Real software | Yes | Separate services |  |  |
| 18.03 | Backups | Implemented | Real software | Yes | backup.sh, restore.sh | Small data only | [backup.sh](../scripts/backup.sh), [restore.sh](../scripts/restore.sh) |
| 18.04 | Recovery targets | Partial | Own tests | Yes | Measured for a cluster on one computer | No agreed targets |  |
| 18.05 | Scale-out | Partial | Own tests | Yes | More collectors and backends | No shards |  |
| 18.06 | Availability | Partial | Real software | Needs setup | high-availability/, test.py | One computer. Failover of PostgreSQL is a decision of a person, and the last change before a crash can be lost. | [test.py](../high-availability/test.py) |
| 18.07 | Site recovery | Not built | Nothing |  |  | No second site |  |
| 18.08 | Disconnected mode | Implemented | Real software | Yes | Works without the internet; lists of vulnerabilities from files |  |  |
| 18.09 | Upgrade safety | Implemented | Real software | Yes | Upgrade and rollback in the test report |  |  |
| 18.10 | Service continuity | Partial | Own tests | Yes | Health of inputs and feeds | Only what is named here exists |  |
| 18.11 | One active scheduler for each job **(0.6)** | Implemented | Real software | Yes | A lock in the database decides which copy of the detector works | Tested on one computer | [detector.py](../backend/app/siem/detector.py), [test.py](../high-availability/test.py), [test_cluster.py](../backend/tests/unit/test_cluster.py) |

## 19 Platform health, capacity and cost

Owner: Platform. Way back: Stop the profile monitoring.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 19.01 | Source health | Implemented | Own tests | Yes | quality.py |  | [quality.py](../backend/app/siem/quality.py) |
| 19.02 | Pipeline health | Implemented | Own tests | Yes | Metrics of the collector |  |  |
| 19.03 | Detection health | Implemented | Own tests | Yes | Rule states, messages |  |  |
| 19.04 | Resource use | Implemented | Own tests | Needs setup | Prometheus, Alertmanager |  |  |
| 19.05 | End-to-end delay | Implemented | Own tests | Yes | health.latency |  |  |
| 19.06 | Synthetic events | Implemented | Own tests | Yes | canary.py, metric and alert on its age |  | [canary.py](../backend/app/siem/canary.py) |
| 19.07 | Load testing | Partial | Own tests | Yes | benchmark.py for minutes | No run over days |  |
| 19.08 | License meters | Not applicable | Nothing |  |  | There is no license to count |  |
| 19.09 | Cost allocation **(0.6)** | Partial | Own tests | Yes | Use of models with their cost, and bytes for each tenant | No prices for storage and computers | [usage.py](../backend/app/siem/usage.py), [test_usage_counts_once](../backend/tests/integration/test_insight.py) |
| 19.10 | Forecasting **(0.6)** | Partial | Own tests | Yes | When the disks are full, with a fast and a slow case. Without two weeks of figures it says that it does not know. | Only for storage | [usage.py](../backend/app/siem/usage.py), [test_a_forecast_says_when_it_does_not_know](../backend/tests/integration/test_insight.py) |

## 20 AI assistance and supervised automation

Owner: Security operations. Way back: AI settings, Policy: turn language models off. Fixed rules answer.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 20.01 | Natural language | Implemented | Own tests | Yes | Assistant, questions as SQL | English |  |
| 20.02 | Case summaries | Implemented | Own tests | Yes | Summaries with references |  |  |
| 20.03 | Alert analysis | Implemented | Own tests | Yes | Groups and chains |  |  |
| 20.04 | Guided triage **(0.6)** | Implemented | Own tests | Yes | A draft for triage with facts, possible explanations, what is missing and next checks | Written by fixed rules unless a model is approved. No large model was graded. | [workflows.py](../backend/app/ai/soc/workflows.py), [test_workflows.py](../backend/tests/integration/test_workflows.py) |
| 20.05 | Content drafting **(0.6)** | Partial | Own tests | Yes | Drafts of searches, hunting plans, texts for cases and ideas for rules | No finished rule with examples | [workflows.py](../backend/app/ai/soc/workflows.py), [test_workflows.py](../backend/tests/integration/test_workflows.py) |
| 20.06 | Knowledge search | Implemented | Own tests | Yes | documents.py, test_knowledge |  | [documents.py](../backend/app/services/documents.py), [test_knowledge.py](../backend/tests/integration/test_knowledge.py) |
| 20.07 | Agent workflows | Implemented | Own tests | Yes | Only tools that read, test_ai_boundary | No button to stop | [test_ai_boundary.py](../backend/tests/unit/test_ai_boundary.py) |
| 20.08 | Input safety | Implemented | Own tests | Yes | test_assistant: an instruction in a log |  | [test_assistant.py](../backend/tests/integration/test_assistant.py) |
| 20.09 | Data governance | Implemented | Own tests | Yes | privacy.py at the one place that every request passes, also after a fallback |  | [privacy.py](../backend/app/ai/privacy.py) |
| 20.10 | Quality review **(0.6)** | Partial | Own tests | Yes | 24 questions with fixed answers, and a count of what people did with each draft | No large model was graded. The questions test the assistant, not the eight workflows. | [evaluation.py](../backend/app/ai/soc/evaluation.py), [workflows.py](../backend/app/ai/soc/workflows.py) |

## 21 Specialized sensors and connected controls

Owner: Collection. Way back: Remove the log source. Stored events stay.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 21.01 | Endpoint security | Implemented | Simulator | Yes | normalizers | No product |  |
| 21.02 | File integrity | Implemented | Simulator | Yes | File events of agents |  |  |
| 21.03 | Posture checks | Partial | Own tests | Yes | Software and scanner results | No results of configuration checks |  |
| 21.04 | Network sensors | Implemented | Simulator | Yes | Suricata, Zeek | Sample lines |  |
| 21.05 | Cloud protection | Implemented | Simulator | Yes | Cloud findings |  |  |
| 21.06 | Email and data | Implemented | Simulator | Yes | Mail rules |  |  |
| 21.07 | Industrial sites | Implemented | Simulator | Yes | rules/industrial.yml, OT assets | No site | [industrial.yml](../rules/industrial.yml) |
| 21.08 | Business systems | Implemented | Simulator | Yes | Database audits |  |  |
| 21.09 | Development tools | Implemented | Simulator | Yes | GitHub audit rules |  |  |
| 21.10 | Physical and IoT | Implemented | Simulator | Yes | Example of a door system |  |  |

## 22 APIs, integration and portability

Owner: Platform. Way back: Revoke the token.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 22.01 | Search interface | Implemented | Own tests | Yes | REST API with pages | No jobs for long searches |  |
| 22.02 | Alert interface | Implemented | Own tests | Yes | REST API |  |  |
| 22.03 | Outbound streams | Implemented | Own tests | Needs setup | Forward by syslog and HTTPS |  |  |
| 22.04 | Service identities **(0.6)** | Implemented | Own tests | Yes | API tokens with rights, an end, a last use, an owner and a purpose |  |  |
| 22.05 | Configuration API | Implemented | Own tests | Yes | REST API |  |  |
| 22.06 | Event callbacks | Implemented | Own tests | Yes | Messages with a stable id | Webhooks of messages are not signed, those of responses are |  |
| 22.07 | Custom extensions | Implemented | Own tests | Yes | Plugins |  |  |
| 22.08 | Content supply | Partial | Own tests | Yes | Origin, license and hash of imported rules | Packages of OriSOC are signed (27.01), and packages of rules are not |  |
| 22.09 | Deployment code | Partial | Own tests | Yes | Backups, CSV, JSON | No move of all content between servers |  |
| 22.10 | Exit and migration | Partial | Own tests | Yes | Versions of API and schema | Only what is named here exists |  |

## 23 Payments and banking

Owner: Payment security. Way back: Remove the source or the plan. Stored events stay.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 23.01 | Events of payment systems **(0.6)** | Implemented | Simulator | Needs setup | One documented format for core banking, switches, ATM, cards, treasury, messages, mobile and internet banking, privileged access, databases and security modules; card messages by data element, and ISO 20022 | No system of a bank was connected. Products have formats of their own, so an export has to fill ours. | [banking.py](../backend/app/siem/parsers/banking.py), [test_banking.py](../backend/tests/unit/test_banking.py) |
| 23.02 | Protected references **(0.6)** | Implemented | Own tests | Needs setup | Account, card, customer and payment numbers become tokens that still join, before anything is stored. Keys, PINs and check numbers are removed. | A changed DATA_TOKEN_KEY starts new tokens. Free text of other logs is only searched for card numbers, and only with MASK_CARD_NUMBERS. | [protect.py](../backend/app/siem/protect.py), [test_secrets_are_stored_nowhere](../backend/tests/unit/test_banking.py), [test_references_become_tokens_that_still_join](../backend/tests/unit/test_banking.py) |
| 23.03 | Detections for payments **(0.6)** | Implemented | Simulator | Yes | 22 rules with examples for what is suspicious, what is allowed and what is maintenance | The amounts and counts are ours. The bank has to set its own. | [payments.yml](../rules/payments.yml), [test_rules.py](../backend/tests/unit/test_rules.py), [test_a_change_of_rights_and_an_unusual_approval_are_found](../backend/tests/integration/test_banking.py) |
| 23.04 | Completeness of a business day **(0.6)** | Implemented | Own tests | Needs setup | Numbers, totals and batches of the source against what is stored: missing, double, late, out of order, and clocks that are ahead. A difference can be explained, and stays visible. | It compares logs, and settles no money | [completeness.py](../backend/app/siem/completeness.py), [banking.py](../backend/app/api/banking.py), [test_completeness_of_a_day](../backend/tests/integration/test_banking.py), [test_when_a_day_is_complete](../backend/tests/unit/test_banking.py) |
| 23.05 | Lost mandatory fields **(0.6)** | Implemented | Own tests | Needs setup | A field that is needed and missing is told once, with the rules that need it, and its return too |  | [completeness.py](../backend/app/siem/completeness.py), [quality.py](../backend/app/siem/quality.py), [test_a_lost_mandatory_field_is_told_once_with_the_rules_that_need_it](../backend/tests/integration/test_banking.py) |

## 24 Governance of access

Owner: Governance. Way back: End the grant, or delete the scope or compartment.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 24.01 | Rights for a time **(0.6)** | Implemented | Own tests | Yes | Asked for with a reason and a ticket, decided by another person, ended by the clock, and looked at afterwards |  | [access.py](../backend/app/services/access.py), [test_rights_for_a_time](../backend/tests/integration/test_access.py), [test_rights_end_early_and_old_requests_count_no_more](../backend/tests/integration/test_access.py) |
| 24.02 | Reviews of access **(0.6)** | Implemented | Own tests | Needs setup | Every account and token with its facts at one moment, a decision for each, and removal that is done at once |  | [access.py](../backend/app/services/access.py), [test_a_review_of_access](../backend/tests/integration/test_access.py) |
| 24.03 | Accounts of one person **(0.6)** | Implemented | Own tests | Needs setup | Accounts that belong to one person count as one in every approval | Somebody has to enter which accounts belong together | [access.py](../backend/app/services/access.py), [test_rights_for_a_time](../backend/tests/integration/test_access.py) |
| 24.04 | Exports with a second person **(0.6)** | Implemented | Own tests | Off | From a number of events on, or for some sources. Each line of the file names who got it. | The mark is a column that somebody can delete | [access.py](../backend/app/services/access.py), [logs.py](../backend/app/api/logs.py), [test_an_export_of_two_persons](../backend/tests/integration/test_access.py) |
| 24.05 | Compartments for cases **(0.6)** | Implemented | Own tests | Needs setup | The database itself hides a case from everybody who is not a member, administrators too | An administrator can make himself a member, and the audit log shows it. Version 0.5 does not know compartments. | [access.py](../backend/app/services/access.py), [0004_version_0_6.sql](../postgres/migrations/0004_version_0_6.sql), [test_cases_in_a_compartment](../backend/tests/integration/test_access.py) |
| 24.06 | Keys managed by the bank **(0.6)** | Not built | Nothing |  |  | Keys are in .env, encrypted backups and the database. There is no connection to a key service or security module of the bank, and no rotation of CREDENTIALS_KEY without entering the credentials again. |  |

## 25 Readiness for audits

Owner: Governance. Way back: End the engagement of the auditor. Test records are kept.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 25.01 | Tests of controls **(0.6)** | Implemented | Own tests | Yes | Every item of a period from 15 populations, a sample drawn by chance that anybody can draw again, a result for each item, and a review by another person. An empty population is never a pass. | Controls outside of OriSOC need evidence from elsewhere | [assurance.py](../backend/app/siem/assurance.py), [governance.py](../backend/app/api/governance.py), [test_a_test_of_a_control](../backend/tests/integration/test_assurance.py), [test_nothing_to_test_is_not_a_pass](../backend/tests/integration/test_assurance.py) |
| 25.02 | Access for an auditor **(0.6)** | Implemented | Own tests | Needs setup | A role that reads the evidence of one period until a day, and nothing else |  | [access.py](../backend/app/services/access.py), [test_an_auditor_needs_an_engagement](../backend/tests/integration/test_access.py), [test_an_auditor_and_the_file_of_a_period](../backend/tests/integration/test_assurance.py) |
| 25.03 | Evidence of a period in one signed file **(0.6)** | Implemented | Own tests | Yes | Controls, tests, whole populations, gaps and sums, with what the file does not show |  | [assurance.py](../backend/app/siem/assurance.py), [signing.py](../backend/app/services/signing.py), [test_an_auditor_and_the_file_of_a_period](../backend/tests/integration/test_assurance.py) |
| 25.04 | Companies that do a part of the work **(0.6)** | Implemented | Own tests | Yes | Service, data, region, contract, last report and the next review | No list of outages and no plan for an exit | [assurance.py](../backend/app/siem/assurance.py), [test_assurance.py](../backend/tests/integration/test_assurance.py) |
| 25.05 | Signatures and an independent check **(0.6)** | Implemented | Own tests | Yes | Ed25519 signatures, keys that are replaced and stay valid, and a program that checks a package without OriSOC and without another library |  | [signing.py](../backend/app/services/signing.py), [verify_evidence.py](../scripts/verify_evidence.py), [test_a_package_can_be_checked_without_orisoc](../backend/tests/integration/test_holds.py), [test_the_verifier_agrees_with_another_library](../backend/tests/integration/test_holds.py) |
| 25.06 | Evidence of changes to OriSOC itself **(0.6)** | Partial | Own tests | Needs setup | Changes of rules, settings and releases are in the audit log and in the comparison of settings | Results of the pipeline and the number of a deployment are not joined with a change | [drift.py](../backend/app/siem/drift.py), [audit.py](../backend/app/services/audit.py), [test_a_changed_setting_is_found_and_told_once](../backend/tests/integration/test_drift_and_live.py) |

## 26 Governance of language models

Owner: Governance. Way back: AI settings: take the approval back, or turn hosted models off.

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 26.01 | Approval of hosted models **(0.6)** | Implemented | Own tests | Off | Nothing goes to a hosted model before somebody approved it for purposes, a kind of data and a time. A change of address, model, version or region ends the approval, and each attempt is checked again. | What the provider does with the data is in a contract that OriSOC cannot check. The region is recorded, and does not choose a provider. | [test_a_hosted_model_waits_for_an_approval](../backend/tests/integration/test_ai_governance.py), [test_a_revoked_approval_stops_the_second_attempt](../backend/tests/integration/test_ai_governance.py) |
| 26.02 | Limits for models **(0.6)** | Implemented | Own tests | Needs setup | Cost, requests, tokens, size and requests at the same time, for each provider and tenant | The cost is an estimate from the prices that you enter | [test_limits_of_cost_rate_size_and_usage](../backend/tests/integration/test_ai_governance.py), [test_requests_at_once](../backend/tests/integration/test_ai_governance.py) |
| 26.03 | Addresses of models **(0.6)** | Implemented | Own tests | Yes | A hosted model has a public address, a local one does not, and a redirect is refused | A firewall should allow only these addresses too | [controls.py](../backend/app/ai/controls.py), [providers.py](../backend/app/ai/providers.py), [test_a_local_model_has_no_public_address](../backend/tests/integration/test_ai_governance.py), [test_failures_are_named](../backend/tests/integration/test_ai_governance.py) |
| 26.04 | Failures of models **(0.6)** | Implemented | Own tests | Yes | Limited tries with a random wait, the pause that the provider asks for, the next approved model, and then fixed rules. Alerts, cases and rules never wait for a model. |  | [test_the_fallback_follows_the_same_rules](../backend/tests/integration/test_ai_governance.py), [test_3_everything_else_goes_on_when_the_model_fails](../backend/tests/integration/test_acceptance.py) |
| 26.05 | Record of each request **(0.6)** | Implemented | Own tests | Yes | Version of the model and of our instructions, decision, failure, cost and evidence. Texts are kept only as far as the policy says. |  | [test_what_the_record_keeps](../backend/tests/integration/test_ai_governance.py) |
| 26.06 | Eight workflows for analysts **(0.6)** | Implemented | Own tests | Yes | Triage, investigation, hunting plan, detection, case, response, intelligence and report. Facts without evidence are taken out, and nothing changes before a person decides. | Graded with a made-up model and fixed rules. The quality of a large model is not known. | [workflows.py](../backend/app/ai/soc/workflows.py), [assistant.py](../backend/app/api/assistant.py), [test_every_workflow_without_a_model](../backend/tests/integration/test_workflows.py), [test_a_model_writes_and_the_server_checks](../backend/tests/integration/test_workflows.py) |
| 26.07 | Corrections by analysts **(0.6)** | Implemented | Own tests | Yes | Accepted, changed or rejected with a reason, counted for each model. Nothing learns from it by itself. |  | [workflows.py](../backend/app/ai/soc/workflows.py), [test_workflows.py](../backend/tests/integration/test_workflows.py) |
| 26.08 | Streaming and vectors **(0.6)** | Not built | Nothing |  |  | Answers are read whole, which the check of an answer needs anyway. No part of OriSOC makes vectors: knowledge is found with words. |  |

## 27 Delivery of releases

Owner: Platform. Way back: Install the earlier package: docs/UPGRADING.md

| ID | Capability | Built | Checked | Active | What it does | Missing, or what remains | Look at |
|---|---|---|---|---|---|---|---|
| 27.01 | Signed package for updates without the internet **(0.6)** | Implemented | Own tests | Needs setup | Source, parts with their sums (CycloneDX), how it was made, and images, in one signed list | Whoever builds it has to keep the key. No independent build. | [test_package_for_an_update_without_internet](../backend/tests/integration/test_drift_and_live.py), [test_bill_of_materials_names_what_is_installed](../backend/tests/integration/test_drift_and_live.py) |
| 27.02 | Settings that changed **(0.6)** | Implemented | Own tests | Needs setup | Models, policies, rules, roles, routing and retention compared with a state that somebody accepted, told once |  | [drift.py](../backend/app/siem/drift.py), [test_a_changed_setting_is_found_and_told_once](../backend/tests/integration/test_drift_and_live.py) |
| 27.03 | Check of real connections **(0.6)** | Implemented | Simulator | Off | One command asks every connection that is on, changes nothing and keeps the result | No real product was there to ask | [verify_live.py](../backend/app/cli/verify_live.py), [test_live_check_asks_only_what_is_on](../backend/tests/integration/test_drift_and_live.py) |
| 27.04 | Scans in the pipeline **(0.6)** | Implemented | Real software | Yes | Known weaknesses of packages and images, and secrets in files |  | [ci.yml](../.github/workflows/ci.yml), [.gitleaks.toml](../.gitleaks.toml), [ci.yml](../.github/workflows/ci.yml) |
| 27.05 | Register of capabilities **(0.6)** | Implemented | Own tests | Yes | This file, its checks and its document |  | [capabilities.yml](../docs/capabilities.yml), [capabilities.py](../backend/tools/capabilities.py), [test_capabilities.py](../backend/tests/unit/test_capabilities.py) |
| 27.06 | Pilot and independent assessment **(0.6)** | Not built | Nothing |  |  | Needs a bank, real sources and several weeks. The plan is in docs/PRODUCTION_READINESS.md. |  |
