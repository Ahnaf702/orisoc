# Changelog

## 0.7.0, release candidate

For people who have to show their work to others. Nothing new leaves OriSOC after the upgrade, and nothing new is on until somebody sets it. See [Upgrades](docs/UPGRADING.md#from-06), the
[release notes](docs/RELEASE_NOTES_0_7_0.md) and the [capability matrix](docs/CAPABILITY_MATRIX.md).

**Added**

- Obligations: 65 laws, guidelines and standards as proposals with their source, decisions by two people, versions, and a list of numbers that contradict each other.
- 62 controls that are measured once for all obligations, with seven states. Findings, exceptions with an end, duties to authorities, and restricted referrals.
- Audits with a plan, independence, working papers, samples that can be drawn again, requests and a conclusion by people. Programs for 13 areas.
- A sealed audit log, a receiver for an independent copy, and programs to check both.
- Reporting: 168 outputs for 20 kinds of readers from one snapshot, in English and Bengali, as PDF, DOCX, XLSX, CSV, HTML, JSON and a signed ZIP. Designs, review, approval, corrections, links, schedules with a calendar. 45 metrics in one dictionary.
- Boards that people build: 14 kinds of widgets, drag and keyboard, drafts, versions, sharing, files, seven templates.
- Playbooks: ways at the same time, loops, other playbooks, maintenance windows, checks in the logs. Starts by clock, case and signed calls. A visual editor, dry runs, twelve ready ones.
- MCP as a client for approved servers, and as a server that only reads.
- A guided way for new log sources, a compatibility matrix, templates for 17 roles, jobs for long searches.
- The contract of the API as OpenAPI with a check for breaks, a collection, and tested examples.
- Screenshots that are taken by a program, with a record of each.

**Changed**

- Sky blue and white is the default look. A saved choice stays.
- The page Reports is called Quick reports.
- `prepare_rollback` prepares the way back to 0.6.
- "message repeated N times" of syslog becomes N events, at most 100 from one line. Before, rules did not see them.
- The checks of the containers no longer load the whole service.
- Actions of programs and of the platform are in the audit log with the time when they happened and the time of their record.

## 0.6.0, release candidate

For banks, and for teams that have to show their work. Nothing leaves OriSOC after the upgrade that did not before, and **hosted language models wait for an approval**. See
[Upgrades](docs/UPGRADING.md#from-05), the [release notes](docs/RELEASE_NOTES_0_6_0.md) and the [capability matrix](docs/CAPABILITY_MATRIX.md).

**Added**

- Payments: a format for the systems of a bank, card messages and ISO 20022, with numbers as tokens and without secrets. 22 rules. Completeness of each business day.
- Lists with an end that rules read and fill. Impossible travel. Expressions and comparisons of any field in searches and rules.
- Access: rights for a time, reviews, limits for sources and fields, compartments, exports with a second person, owners of tokens.
- Sign-in with LDAP, SAML 2.0 and passkeys.
- Evidence: holds that outlive the retention, a chain of custody, signed packages with a checker of its own, archives with a lock, and a comparison of settings.
- Readiness for audits: tests of controls with samples, 34 starts for SOC 2, companies, a role for auditors, and one signed file for a period.
- Language models: approval for purposes and kinds of data, budgets, limits, exact versions. Eight workflows that write drafts with evidence.
- Work: playbooks, tasks, duty, handovers, tickets in Jira and ServiceNow, questions to computers through Fleet, changes of many alerts.
- Boards, notebooks, two searches together, sharing of indicators, use and forecast, grants for people of the provider.
- Logs from object storage. Room for important senders when too much arrives.
- For releases: a register of capabilities with a check, a signed package with a bill of materials, a check of real connections, and a search for secrets in the pipeline.

**Changed**

- `prepare_rollback` prepares the way back to 0.5.
- Failures of archives, service desks and Fleet have their own codes, and no longer `ai_provider_error`.

## 0.5.0, release candidate

Nothing new is on after the upgrade until somebody sets it. See [Upgrades](docs/UPGRADING.md#from-04), the
[release notes](docs/RELEASE_NOTES_0_5_0.md) and the [capability matrix](docs/CAPABILITY_MATRIX.md).

**Added**

- Sign-in: a second factor with recovery codes, single sign-on with OpenID Connect, emergency accounts, a list of
  sessions, an end after idle time, a fresh proof before wide changes, and tokens for other systems.
- Messages by mail and webhook, with routes, quiet times, retries, a history, and escalation when nobody takes an alert.
- Alertmanager, a regular test event through every stage, and a call to a service outside while the monitoring works.
- Health of log sources: lost fields, unread lines, unusual volume, silence.
- Urgent rules every 10 seconds, the measured delay of each stage, and ATT&CK coverage from the events of today.
- Proposals for rules: comparison on past events, a trial without alerts, approval by a second person, and take back.
  Import of a part of Sigma. Narrow exceptions from harmless alerts, with an end.
- Alternatives of several terms in brackets, in searches and rules.
- Privacy: every request to a hosted model passes one check. Free text stays inside, and known names become stand-ins.
- Knowledge: documents of the team with approval, which the assistant finds and cites. A fixed set of 24 questions to
  compare models.
- SNMP version 3 traps, and client certificates for web APIs.
- Public lists of vulnerabilities, matched to installed versions with a confidence. Works from files too.
- Service levels with working hours and pauses, evidence behind controls with a start for PCI DSS, ISO/IEC 27001 and
  NIST CSF, evidence packages of a case, and alerts when somebody weakens the protection of OriSOC.
- Optional: both databases on two servers, with a move from one server, backup, restore and a failover command.
- `prepare_rollback`, for the way back to 0.4.

**Changed**

- Hosted language models no longer get messages, command lines, web addresses and notes unless the policy says so.
- Conversations are checked against the present rights of the reader each time.

**From the work after 0.4.0**

- A virtual appliance: an OVA with Ubuntu Server 24.04 and OriSOC installed, for VMware ESXi, Workstation and
  VirtualBox. It makes its own passwords, keys and certificate at its first start. `appliance/build.sh` builds it.
  See the [appliance guide](docs/APPLIANCE_GUIDE.md).
- `ansible/deploy.yml`, one command for a fresh Ubuntu Server 24.04. A read-only preflight comes first, and stops before
  the first change when something is missing. `orisoc_profile: production` makes it stricter.
- `playbooks/acceptance.yml` follows a test event to an alert and a closed case. `playbooks/rollback.yml` goes back to an
  earlier release, with a backup and your consent.
- Guides: [step by step](docs/DEPLOY_UBUNTU_24_04.md), [operator runbook](docs/OPERATOR_RUNBOOK.md),
  [production readiness](docs/PRODUCTION_READINESS.md), [test report](docs/DEPLOYMENT_TEST_REPORT.md).
- **Changed:** `playbooks/deploy.yml` is now `playbooks/release.yml`.
- Corrected: with a disk of its own for `/var/lib/docker`, the checks measured the free space of the system disk.
- Corrected: a relative path of a certificate, such as `files/siem.crt`, was not found.

## 0.4.0

The project is now called **OriSOC — AI-Powered Security Operations Center**. It was Vigitara before.

**Added**

- Integrations: a catalog of 466 products of 295 vendors with an honest state for each, 39 presets for vendor APIs,
  encrypted credentials, connection tests, health, statistics and problems on one page.
- 103 normalizer profiles on top of 20 parsers, with versions, sample lines and expected results.
- Inputs: SQL Server, Oracle, CockroachDB, Firebird, ClickHouse and SQLite; SNMP polling (2c and 3); web APIs with
  OAuth 2, pages, time windows, field mapping, rate limits and retries.
- Webhooks with signatures, the HTTP event collector, and a script for Windows event logs and WMI.
- Plugins for parsers and inputs of your own.
- 196 more detection rules, now 315 with 671 tests. A new kind of rule finds what is missing.
- Attack chains across alerts, related cases, groups of similar events, and indicators from the text of a report.
- The AI SOC Assistant: 26 tools that read your data, evidence with event ids, times and sources, and conversations.
- Several language models with a fallback order, a policy for each tenant, limits, and a log of every request. A
  model server in Compose for installations that let nothing out.
- Guides for integrations, onboarding, normalizers, rules, hunting, Docker, the assistant and language models.

**Changed**

- Containers, volumes, folders, commands, databases and accounts have the new name. A playbook moves an installation
  of 0.3. See [Upgrades](docs/UPGRADING.md#from-03-vigitara) for this and for what still answers to the old name.
- `.env` has the new secret `CREDENTIALS_KEY`.
- Rule codes begin with `ORI-`.
- The page Ask is called "Questions as SQL". The assistant is its own page.
- The time limit for language models is 60 seconds instead of 30.

## 0.3.0

The project is now called **Vigitara**. It was Eventscope before.

**Added**

- Tenants with their own databases, users, limits and rules. Roles of your own.
- Cases with evidence, notes, timeline, escalation, analysis and an investigation report.
- Response actions: simulated by default, with approval by a second person, block lists for firewalls, a signed
  webhook, undo, and an audit chain.
- Behavior analysis of users, hosts and addresses, and risk scores with reasons.
- A rule library in files, with 119 rules, tests, versions and ATT&CK coverage.
- Hunting workspace, live events, network page, and an analysis of one account, computer or indicator.
- Assets, software, vulnerabilities, groups and dependencies, with import and discovery.
- NetFlow, IPFIX, sFlow and SNMP traps. Inputs for Kafka, NATS, SQL, Elasticsearch, web APIs, files, FTP, VMware,
  STIX/TAXII, indicator lists and CMDB. XML and CSV. Routing of events.
- New indicators are also searched in events that are stored already.
- Reports as PDF and CSV, also on a schedule.
- Cold storage on S3 or a second disk, remote collectors, standby detector, several backends.
- Prometheus and Grafana with a dashboard and alert rules.
- Encrypted backups, new Ansible roles and playbooks with rollback, dark look.
- nginx limits requests per address.

**Changed**

- PostgreSQL is a second database. `.env` needs `POSTGRES_ADMIN_PASSWORD` and `POSTGRES_APP_PASSWORD`.
- Volumes, folders, commands and accounts have the new name. The way from 0.2 is in
  [Upgrades](docs/UPGRADING.md#from-02-eventscope).
- The key header `X-Eventscope-Key` is now `X-Vigitara-Key`.
- Documents have new names, and the Ansible files moved to `playbooks/` and `inventory/`.

## 0.2.0

The project becomes a SOC and SIEM platform. The analytics features stay as they were.

**Added**

- Syslog collector (UDP, TCP, TLS) with a disk spool, and log intake over HTTPS with a key per source.
- 17 log parsers, custom parsers in the web app, and one common set of fields.
- Log search with its own language, histogram, value counts and export.
- 16 detection rules, a rule editor with a test, alerts with evidence, notes, assignment and history.
- Threat intelligence: indicator lists, OpenCTI and VirusTotal.
- Alert summaries that show their queries and results. Security questions in Ask.
- Security overview and report.
- Ansible installation for Ubuntu Server 22.04 and 24.04, HTTPS, backup, restore and verification.
- Example configurations for rsyslog, Fluent Bit and Vector.

**Changed**

- `.env` needs the new secret `CLICKHOUSE_INGEST_PASSWORD`. Run `./scripts/init-env.sh --update`.
- The start page is the security overview instead of the dashboard.
- Compose starts two more services, `collector` and `detector`, and listens on ports 5514 and 6514.
- `frontend/nginx.conf` moved most of its content to `frontend/app.conf`.

See [docs/UPGRADING.md](docs/UPGRADING.md) for the steps. Migrations 0006 and 0007 add tables and do
not touch stored data.

## 0.1.0

Event import, dashboards, event explorer and the assistant.
