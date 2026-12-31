# Capability matrix

All 220 entries of the checklist for version 0.5.0, once each. This is the record of what OriSOC does, what it does not
do, and how far each statement was checked. Names of files are below `backend/app`, `backend/tests` or `rules` unless
a folder is given.

| Result | Entries | Meaning |
|---|---|---|
| Verified | 115 | Works in tests against real ClickHouse and PostgreSQL, and real software where the entry needs some |
| Synthetic | 23 | Works with documented or made-up records, or a simulated service. **No product was connected.** |
| Partial | 66 | A part works. The last column says what is missing. |
| Not built | 15 | Nothing or next to nothing |
| Not applicable | 1 | |

**Changed** marks the 50 entries where version 0.5.0 added or repaired something. The others were found, tested again
and left as they were. "Verified" is about one virtual machine and small data. It is not a statement about your network.

How to repeat it: `cd backend && pytest` for all of it, with the databases of `docker-compose.test.yml`. The results,
the environment and what was not run are in the [test report](TEST_REPORT.md).

## 01 Telemetry sources and coverage

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 01.01 | Windows activity | Synthetic |  | parsers/windows.py, test_siem_parsers | Never run on a Windows computer. PowerShell script blocks are kept, not analyzed. |
| 01.02 | Linux and Unix | Verified |  | parsers/linux.py, rules for sudo, sshd and auditd | Records of a real Ubuntu, not of every distribution |
| 01.03 | Identity services | Synthetic |  | Okta, Entra ID, Duo and others in parsers/cloud.py and normalizers | No account of a provider was available |
| 01.04 | Network controls | Synthetic |  | normalizers/firewalls.yml, parsers/network.py | Lines from documentation, no device |
| 01.05 | Network services | Partial |  | DNS and DHCP lines are read | No table of address leases over time |
| 01.06 | Applications | Synthetic |  | parsers/applications.py, normalizers/databases.yml | Request ids are kept in fields, and not joined |
| 01.07 | Cloud services | Synthetic |  | CloudTrail, Google Cloud, Microsoft cloud | Documented records, no cloud account |
| 01.08 | Workloads | Synthetic |  | Kubernetes audit, VMware simulator, container rules | Serverless only through cloud logs |
| 01.09 | Security tools | Synthetic |  | normalizers/endpoint_and_threats.yml | No product was connected |
| 01.10 | Specialized data | Synthetic |  | rules/industrial.yml, door systems as an example plugin | Synthetic records only |

## 02 Collection methods and connectors

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 02.01 | Syslog delivery | Verified |  | collector.py, test_siem | UDP, TCP and TLS, a long message is cut at 64 kB |
| 02.02 | Event formats | Verified |  | parsers/generic.py, custom.py, xml_records.py |  |
| 02.03 | Windows delivery | Partial |  | scripts for Windows, Fluent Bit, NXLog and Winlogbeat formats | Not run on Windows. ETW is not built: it needs a Windows computer to build and test. |
| 02.04 | File collection | Verified |  | inputs/files.py | Joined lines only where the format names a start |
| 02.05 | Remote polling | Verified |  | inputs/databases.py, SNMP polling with net-snmp | MySQL, SQL Server and Oracle never answered |
| 02.06 | APIs and hooks | Partial | Changed | Client certificates: inputs/web.py, test_client_certificates against a TLS server that asks for one | Kerberos is not built. It needs a system library and a key distribution center to test. |
| 02.07 | Event brokers | Verified |  | Kafka and NATS with real servers | No cloud event hub |
| 02.08 | Flows and traps | Verified | Changed | SNMP version 3 traps: snmp_v3.py, test_snmp_v3 with packets of pysnmp | No real router or switch |
| 02.09 | Object and batch | Partial |  | Folder and FTP inputs, gzip | No object storage as a source, no manifests |
| 02.10 | Connector kit | Verified |  | plugins.py, HTTP input, own parsers |  |

## 03 Reliable delivery and routing

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 03.01 | Collector fleet | Partial |  | Remote collectors with heartbeats and versions | No central rollout of settings |
| 03.02 | Local buffering | Verified |  | Disk spool with a limit, metrics |  |
| 03.03 | Recovery | Verified |  | Batch numbers, test_no_events_are_lost |  |
| 03.04 | Protected links | Verified |  | TLS with client certificates for syslog |  |
| 03.05 | Filtering | Verified |  | routing.py |  |
| 03.06 | Route and copy | Verified |  | routing.py, tenants by sender and key |  |
| 03.07 | Edge processing | Not built |  | Masking and enrichment happen in the center | No processing at the edge apart from a remote collector |
| 03.08 | Burst control | Partial |  | Limits per tenant, backpressure | No lanes with priority |
| 03.09 | Duplicates | Verified |  | Batch tokens, clusters, suppression |  |
| 03.10 | Rejected events | Partial |  | Nothing is dropped: failed lines are stored with their state | No reprocessing of stored lines after a parser was repaired |

## 04 Parsing, normalization and data quality

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 04.01 | Source identity | Verified |  | Source, type, parser and collector with each event |  |
| 04.02 | Field extraction | Verified |  | json_path.py, custom.py |  |
| 04.03 | Common schema | Verified |  | schema.py, one search across sources |  |
| 04.04 | Time handling | Verified |  | Time zone per source, event and arrival time |  |
| 04.05 | Types and units | Partial |  | Typed columns | An absent number is stored as 0 |
| 04.06 | Raw evidence | Verified |  | The original record is kept with each event |  |
| 04.07 | Schema timing | Partial |  | Parsing on arrival, versions of parsers | Older events keep their old fields |
| 04.08 | Interoperability | Partial |  | Own schema, reads ECS and part of OCSF | No export in an open schema |
| 04.09 | Parser tests | Verified |  | One sample per parser and profile | Few localized and oversized ones |
| 04.10 | Drift monitoring | Verified | Changed | quality.py, test_delivery: a lost field is told once, and its return | New event types are not told |

## 05 Storage, retention and evidence

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 05.01 | Storage engine | Verified |  | ClickHouse, partitions by week |  |
| 05.02 | Retention policy | Verified |  | Retention per source, by event time |  |
| 05.03 | Capacity control | Partial |  | Disk space and an alert | No forecast |
| 05.04 | Protection | Partial |  | Encrypted backups, encrypted credentials | Data at rest needs an encrypted disk |
| 05.05 | Storage tiers | Partial |  | Cold storage on S3 with SeaweedFS | The second disk was run in no test of this release. HDFS is not built: current ClickHouse versions have no supported HDFS disk. |
| 05.06 | Archive recovery | Partial |  | Restore of a backup | No restore of a time window beside the live data |
| 05.07 | Data lake | Partial |  | Search across hot and cold | No open table format |
| 05.08 | Write protection | Not built |  |  | Locks have to be set in the object storage |
| 05.09 | Evidence hold | Not built |  | Evidence in a case is a copy and outlives the retention | No hold with an approval |
| 05.10 | End of life | Partial |  | Expiry by ClickHouse, removal of a tenant | Backups are not cleaned of single records |

## 06 Asset, identity and exposure context

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 06.01 | Asset inventory | Verified |  | assets.py |  |
| 06.02 | Business context | Verified |  | Importance, environment, groups |  |
| 06.03 | Identity profiles | Partial |  | Users with their domain | No merge of aliases |
| 06.04 | Network zones | Partial |  | Direction from private addresses | No own zones |
| 06.05 | Discovery | Verified |  | Discovery from logs, SNMP inventory |  |
| 06.06 | Historical mapping | Not built |  | Address and host at the time of the event only | No table of leases |
| 06.07 | Asset database | Synthetic |  | inputs/feeds.py cmdb | Simulated server |
| 06.08 | Exposure data | Verified | Changed | vulnerabilities.py, test_vulnerabilities: affected, fixed, unknown, withdrawn | Invented records. The public list was not reachable from the test environment. |
| 06.09 | Entity graph | Partial |  | Dependencies of assets, relation graph of events | No permissions |
| 06.10 | Context quality | Partial |  | Unconfirmed assets, history | No merge or split |

## 07 Threat intelligence and enrichment

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 07.01 | Reference lists | Partial |  | Indicator lists with an expiry | No general keyed lists |
| 07.02 | Indicator types | Verified |  | intel.py, ioc.py |  |
| 07.03 | Provenance | Verified |  | Source, score, validity |  |
| 07.04 | Feed ingestion | Synthetic |  | TAXII 2.1, OpenCTI, lists | Simulated servers |
| 07.05 | Feed hygiene | Partial |  | Expiry, one entry per value | A stale feed is shown, and not told |
| 07.06 | Matching stage | Verified |  | On arrival and in searches |  |
| 07.07 | Historical match | Verified |  | retro.py |  |
| 07.08 | External lookups | Synthetic |  | VirusTotal | Simulated. No passive DNS, no WHOIS. |
| 07.09 | Threat context | Partial |  | From OpenCTI | No knowledge base of its own |
| 07.10 | Sharing | Not built |  |  | No sharing of indicators |

## 08 Detection rules and correlation

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 08.01 | Single event | Verified | Changed | query.py with alternatives in brackets, matcher.py |  |
| 08.02 | Thresholds | Verified |  | sliding_threshold, tests below, at and above |  |
| 08.03 | Ordered sequence | Verified |  | match_sequence |  |
| 08.04 | Cross-source join | Verified |  | Sequences across sources with a different field per step |  |
| 08.05 | Scheduling | Verified | Changed | engine.run_urgent, test_live_coverage: five alerts within 10 s, none twice | Not measured under a long mixed load |
| 08.06 | Missing event | Verified |  | Absence rules |  |
| 08.07 | Stateful lists | Not built |  |  | No lists that rules write |
| 08.08 | Rule chaining | Verified |  | chains.py |  |
| 08.09 | Window logic | Partial |  | Sliding windows, late events | No session windows |
| 08.10 | Historical runs | Verified | Changed | proposals.compare, trial without alerts |  |

## 09 Behavior analytics and risk scoring

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 09.01 | Priority model | Verified |  | risk.py |  |
| 09.02 | Individual baseline | Verified |  | behavior.py |  |
| 09.03 | Peer comparison | Verified |  | Outliers among peers | Peers come from behavior, not from a directory |
| 09.04 | First observation | Verified |  | first_seen rules, behavior |  |
| 09.05 | Time series | Partial |  | Baselines by day and hour | No model of seasons |
| 09.06 | Location analysis | Not built |  | A new country is noticed | No distance, no trusted exits |
| 09.07 | Risk accumulation | Partial |  | Scores with reasons and caps | No decay by a policy |
| 09.08 | Entity links | Partial |  | Chains with reasons |  |
| 09.09 | Model lifecycle | Partial |  | Fixed statistics with settings | Nothing is trained |
| 09.10 | Explanations | Verified |  | Usual range, value, reasons |  |

## 10 Detection engineering and coverage

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 10.01 | Content library | Verified |  | rules/, integrations/, normalizers/ |  |
| 10.02 | Rule authoring | Verified |  | Editor with a preview |  |
| 10.03 | Rule metadata | Verified |  | Rule fields | An owner only for exceptions |
| 10.04 | Tuning | Verified | Changed | Exceptions with reason, owner and end; maintenance periods |  |
| 10.05 | ATT&CK mapping | Verified | Changed | health.py: mapped, on, fed, evaluated, tested, weak |  |
| 10.06 | Portable content | Verified | Changed | sigma.py, test_sigma, test_proposals | Rules of the tests are our own. The support table is in the rule guide. |
| 10.07 | Detection as code | Partial | Changed | Rules in files with tests in the pipeline; revisions and approvals in the platform | No sync from a repository |
| 10.08 | Regression tests | Verified | Changed | 671 examples, comparison on past events |  |
| 10.09 | Release process | Verified | Changed | Proposal, trial, approval, rollback | A trial is silent. No rollout to a part of the sources. |
| 10.10 | Effectiveness | Verified | Changed | health.py, alerts in 7 days, failures |  |

## 11 Search and threat hunting

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 11.01 | Search modes | Partial |  | Text, fields, wildcards | No regular expressions in the search |
| 11.02 | Query language | Partial |  | Search language, counts, buckets, questions as SQL | No calculations in the search language |
| 11.03 | Drill-down | Verified |  | Links keep time and filter |  |
| 11.04 | Saved searches | Partial |  | Saved and shared searches | No schedule |
| 11.05 | Advanced joins | Partial |  | Sequences and absence | No join in the search |
| 11.06 | Search in place | Partial |  | Hot and cold in one search | No remote clusters |
| 11.07 | Live analysis | Verified |  | Live page |  |
| 11.08 | Hunt workspace | Partial |  | Hunting page, templates, cases as a place for evidence | No hypotheses with owners |
| 11.09 | Notebooks | Not built |  |  | No notebooks |
| 11.10 | Query controls | Partial |  | Limits for time, rows and memory, quotas | No button to cancel |

## 12 Investigation and forensic evidence

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 12.01 | Alert evidence | Verified | Changed | Alert page; packages name the revision of the rule |  |
| 12.02 | Entity pivot | Verified |  | investigation.py |  |
| 12.03 | Timeline | Verified |  | Case timeline |  |
| 12.04 | Scope analysis | Verified |  | Affected systems |  |
| 12.05 | Relationship view | Verified |  | Relation graph |  |
| 12.06 | Endpoint detail | Partial |  | Processes with parents | No tree across hosts, no snapshots |
| 12.07 | Network detail | Partial |  | Flows and DNS | Packets made by tests. No packet capture. |
| 12.08 | Live investigation | Not built |  |  | No live questions to computers |
| 12.09 | Evidence custody | Verified | Changed | evidence.py: custody, hashes, audit entry |  |
| 12.10 | Investigation export | Verified | Changed | test_governance: the package is checked with its sums, and redacted |  |

## 13 Alert triage and case management

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 13.01 | Analyst queue | Partial |  | Filters, risk order | No change of many at once |
| 13.02 | Alert grouping | Verified |  | Suppression, clusters, chains |  |
| 13.03 | Case creation | Verified |  | cases.py |  |
| 13.04 | Routing | Partial | Changed | Routes by severity and owner, escalation when nobody takes an alert | No duty roster |
| 13.05 | Status workflow | Verified | Changed | Steps with times |  |
| 13.06 | Collaboration | Partial |  | Notes, evidence, handover note | No tasks, no files |
| 13.07 | Service targets | Verified | Changed | service_levels.py: pause, handover, reopening, holidays, clock change |  |
| 13.08 | Related cases | Verified |  | Related cases with reasons | No parent and child |
| 13.09 | Ticket exchange | Not built |  |  | No exchange with a service desk |
| 13.10 | Lessons learned | Verified | Changed | proposals.suggest from closed alerts |  |

## 14 Automation and response

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 14.01 | Notifications | Verified | Changed | delivery.py with a real SMTP dialog over TLS, Alertmanager configuration checked | No real mail provider or chat |
| 14.02 | Response guides | Verified | Changed | Guidance in each rule, runbooks |  |
| 14.03 | Workflow engine | Not built |  | Single actions with approval | No playbooks with branches. A SOAR can be called. |
| 14.04 | Approval gates | Verified |  | response.py |  |
| 14.05 | Execution safety | Verified |  | Protected targets, simulation is the default |  |
| 14.06 | Failure handling | Partial |  | Retries, results, undo |  |
| 14.07 | Endpoint action | Synthetic |  | Signed webhook | No endpoint product |
| 14.08 | Identity action | Synthetic |  | Signed webhook | No identity service |
| 14.09 | Network and mail | Synthetic |  | Block lists with an end | No firewall read them |
| 14.10 | Run history | Verified |  | Audit chain with hashes |  |

## 15 Dashboards, reporting and audit evidence

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 15.01 | Operational views | Verified |  | Overview |  |
| 15.02 | Interactive views | Partial |  | Charts, tables, map of techniques | No own dashboards for security data |
| 15.03 | Scheduled reports | Verified | Changed | Reports tell by mail; the link asks for a sign-in |  |
| 15.04 | Exports | Verified |  | CSV, PDF, JSON |  |
| 15.05 | Audit trail | Verified |  | Audit log |  |
| 15.06 | Control mapping | Verified | Changed | controls.py: PCI DSS 4.0.1, ISO/IEC 27001:2022, NIST CSF 2.0, own ones | 21 controls to start with. No statement of compliance. |
| 15.07 | Evidence packs | Verified | Changed | Evidence package | For cases. Reports are kept as files. |
| 15.08 | Service metrics | Verified | Changed | Report of service levels with counts and missing times |  |
| 15.09 | Detection quality | Partial | Changed | Rule states, harmless and confirmed alerts in proposals | No page with rates |
| 15.10 | Executive trends | Partial |  | Executive report | No corrective actions |

## 16 Platform security and data privacy

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 16.01 | Authentication | Verified | Changed | sso.py, factors.py, test_sign_in with a test provider | No real identity provider. No SAML, no LDAP, no passkeys. |
| 16.02 | Role separation | Verified |  | Roles, own roles |  |
| 16.03 | Data scope | Partial |  | Tenants and rights by area | No rights for single sources or fields |
| 16.04 | Secret handling | Verified |  | credentials.py |  |
| 16.05 | System audit | Verified |  | Audit log | The copy elsewhere has to be set up |
| 16.06 | Hardening | Verified |  | Hardening guide, scans in the pipeline |  |
| 16.07 | Field protection | Verified | Changed | ai/privacy.py, test_privacy | Views for people show all fields |
| 16.08 | Data boundaries | Partial | Changed | AI policy, what leaves is logged | No register for each kind of data |
| 16.09 | Session controls | Verified | Changed | Idle time, end of sessions, fresh proof for wide changes | No limits by device |
| 16.10 | Tamper alerts | Verified | Changed | self_watch.py |  |

## 17 Multi-tenancy and managed security services

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 17.01 | Tenant boundary | Verified |  | test_tenants, row security |  |
| 17.02 | Source assignment | Verified |  | By key and sender | Unknown senders go to the first tenant |
| 17.03 | Overlapping data | Verified |  | Own databases per tenant |  |
| 17.04 | Delegated roles | Partial |  | Administrators per tenant |  |
| 17.05 | Provider console | Partial |  | Switch of the tenant | No view across tenants |
| 17.06 | Shared content | Partial |  | One library, own changes stay |  |
| 17.07 | Service quotas | Partial |  | Events per second | No storage quota |
| 17.08 | Customer portal | Partial |  | Roles for reading | No portal of its own |
| 17.09 | Usage accounting | Not built |  | Counts per source | No accounting |
| 17.10 | Tenant lifecycle | Partial |  | Create, suspend, delete by command | No export at the end |

## 18 Deployment, scaling and recovery

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 18.01 | Deployment model | Partial |  | Compose, Ansible, appliance | See 18.03 and the test report for what ran on what |
| 18.02 | Component design | Verified |  | Separate services |  |
| 18.03 | Backups | Verified |  | backup.sh, restore.sh | Small data only |
| 18.04 | Recovery targets | Partial | Changed | docs/HIGH_AVAILABILITY.md: 0.4 to 10.6 s for ClickHouse, 2.8 s after the decision for PostgreSQL | Measured on one computer. No targets were agreed, and a rebuild from a backup was timed only with small data. |
| 18.05 | Scale-out | Partial |  | More collectors and backends | No shards |
| 18.06 | Availability | Partial | Changed | high-availability/, test.py, restore into a cluster | One computer. A person decides the failover of PostgreSQL. The proxy and the collector are on one server. |
| 18.07 | Site recovery | Not built |  |  | No second site |
| 18.08 | Disconnected mode | Verified | Changed | Works without the internet; lists of vulnerabilities from files |  |
| 18.09 | Upgrade safety | Verified | Changed | DEPLOYMENT_TEST_REPORT.md: 0.4.0 to 0.5.0, repeated, back and forward | Small data |
| 18.10 | Service continuity | Partial |  | Health of inputs and feeds |  |

## 19 Platform health, capacity and cost

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 19.01 | Source health | Verified | Changed | quality.py |  |
| 19.02 | Pipeline health | Verified |  | Metrics of the collector |  |
| 19.03 | Detection health | Verified | Changed | Rule states, messages |  |
| 19.04 | Resource use | Verified | Changed | Prometheus, Alertmanager |  |
| 19.05 | End-to-end delay | Verified | Changed | health.latency |  |
| 19.06 | Synthetic events | Verified | Changed | canary.py, metric and alert on its age |  |
| 19.07 | Load testing | Partial |  | benchmark.py for minutes | No run over days |
| 19.08 | License meters | Not applicable |  | There is no license to count |  |
| 19.09 | Cost allocation | Not built |  |  |  |
| 19.10 | Forecasting | Not built |  |  |  |

## 20 AI assistance and supervised automation

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 20.01 | Natural language | Verified |  | Assistant, questions as SQL | English |
| 20.02 | Case summaries | Verified |  | Summaries with references |  |
| 20.03 | Alert analysis | Verified |  | Groups and chains |  |
| 20.04 | Guided triage | Partial | Changed | Next steps, runbooks | No likely disposition |
| 20.05 | Content drafting | Partial |  | Drafts of searches | No drafts of rules |
| 20.06 | Knowledge search | Verified | Changed | documents.py, test_knowledge |  |
| 20.07 | Agent workflows | Verified |  | Only tools that read, test_ai_boundary | No button to stop |
| 20.08 | Input safety | Verified | Changed | test_assistant: an instruction in a log |  |
| 20.09 | Data governance | Verified | Changed | privacy.py at the one place that every request passes, also after a fallback |  |
| 20.10 | Quality review | Partial | Changed | evaluation.py, 24 questions, run with the fixed rules | No large model was graded |

## 21 Specialized sensors and connected controls

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 21.01 | Endpoint security | Synthetic |  | normalizers | No product |
| 21.02 | File integrity | Synthetic |  | File events of agents |  |
| 21.03 | Posture checks | Partial |  | Software and scanner results | No results of configuration checks |
| 21.04 | Network sensors | Synthetic |  | Suricata, Zeek | Sample lines |
| 21.05 | Cloud protection | Synthetic |  | Cloud findings |  |
| 21.06 | Email and data | Synthetic |  | Mail rules |  |
| 21.07 | Industrial sites | Synthetic |  | rules/industrial.yml, OT assets | No site |
| 21.08 | Business systems | Synthetic |  | Database audits |  |
| 21.09 | Development tools | Synthetic |  | GitHub audit rules |  |
| 21.10 | Physical and IoT | Synthetic |  | Example of a door system |  |

## 22 APIs, integration and portability

| ID | Capability | Result | Version 0.5.0 | Where, and what was checked | Missing, or remaining risk |
|---|---|---|---|---|---|
| 22.01 | Search interface | Verified |  | REST API with pages | No jobs for long searches |
| 22.02 | Alert interface | Verified |  | REST API |  |
| 22.03 | Outbound streams | Verified |  | Forward by syslog and HTTPS |  |
| 22.04 | Service identities | Verified | Changed | API tokens with rights, an end and a last use |  |
| 22.05 | Configuration API | Verified |  | REST API |  |
| 22.06 | Event callbacks | Verified | Changed | Messages with a stable id | Webhooks of messages are not signed, those of responses are |
| 22.07 | Custom extensions | Verified |  | Plugins |  |
| 22.08 | Content supply | Partial | Changed | Origin, license and hash of imported rules | No signatures |
| 22.09 | Deployment code | Partial |  | Backups, CSV, JSON | No move of all content between servers |
| 22.10 | Exit and migration | Partial |  | Versions of API and schema |  |
