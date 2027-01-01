# OriSOC

[![CI](https://github.com/Ahnaf702/orisoc/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahnaf702/orisoc/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.7.0--rc-informational)
![License](https://img.shields.io/github/license/Ahnaf702/orisoc)

**AI-Powered Security Operations Center.** A SOC and SIEM that you host yourself. OriSOC collects logs, brings them into
one language, finds attacks across all of them, and guides analysts from the alert to the closed case. Every score,
summary and answer shows the events behind it.

![The security overview](docs/images/overview.png)

| | |
|---|---|
| **Collect** | A catalog of 466 products of 295 vendors, which says for each one how far it was tested. Syslog, HTTPS, webhooks, NetFlow, IPFIX, sFlow, SNMP up to version 3, Kafka, NATS, nine kinds of databases, files, FTP, VMware, and any web API with JSON. Encrypted credentials, connection tests, and one page for the health of all. |
| **Normalize** | 126 versioned normalizers from Linux, Windows, firewalls, endpoints, identity, databases, clouds and payment systems, and your own without code |
| **Detect** | 337 tested rules with ATT&CK techniques: thresholds, sequences across sources, first-time events, and things that did not happen. Behavior analysis finds what is unusual, and says why. Attack chains join alerts into one story. Changes to rules can be compared on past events, tried silently, and approved by a second person. |
| **Investigate** | Search with its own simple language, hunting workspace, network map, timelines, cases with evidence, assets with their vulnerabilities |
| **Ask** | An assistant that answers in plain English with evidence: event ids, times and sources. It keeps what was observed apart from what it may mean. It works without a language model, and can use several, local or hosted, under a policy that you set. Names and free text stay inside. |
| **Respond** | Block, isolate, lock and notify. Simulated by default. Real actions need a second person, and a chain of audit records shows every step. |
| **Automate** | Playbooks with a visual editor, branches, ways at the same time, loops, questions to people and a way to undo. Twelve ready ones. Tasks, duty, handovers, and tickets in both directions. |
| **See** | Boards that everybody builds for himself, with 14 kinds of widgets. Sharing one gives no right to data. |
| **Report** | 168 reports for 20 kinds of readers from one snapshot, in English and Bengali, as PDF, Word, Excel, CSV, HTML, JSON or a signed file |
| **Govern** | 65 laws and standards as proposals for your legal people, 62 controls that are measured once for all of them, findings, exceptions with an end, duties to authorities. Rights for a time, reviews, limits for sources and fields. |
| **Prove** | Audits from the plan to the end, samples that anybody can draw again, a sealed audit log, holds that outlive the retention, and signed files that are checked without OriSOC |
| **Connect programs** | A documented API with a check for breaks, and MCP in both directions: approved servers of threat intelligence, and five tools that only read |
| **For banks** | Payment events without card numbers and secrets, 22 rules for payments, and a daily answer to "is anything missing?" |
| **Operate** | Several tenants, roles, second factor, single sign-on with OpenID Connect and SAML, LDAP, passkeys, messages by mail, cold storage on S3, encrypted backups, remote collectors, monitoring that watches itself, Ansible for Ubuntu Server, and an optional cluster |

**Version 0.7.0 is a release candidate.** It passes its own tests on one machine. It has not yet met real devices, a system of a
bank, a commercial identity provider, a real mail server or a real load. It is no certificate, no legal advice, and makes nobody compliant. Read [proof of concept or production?](docs/PRODUCTION_READINESS.md)
before you rely on it.

The [feature matrix](docs/FEATURE_MATRIX.md) says honestly what is implemented, what is partial, and what was
only tested with simulated systems. Most commercial products in the catalog were never connected, because no account
or device was available.

![The assistant with its evidence](docs/images/assistant.png)

## Screenshots

| | |
|---|---|
| ![Board of an analyst with urgent alerts, open cases, sources, the queue and events over time](docs/images/board-analyst.png) | ![The same board while it is changed: each widget has a handle, settings and a corner for its size](docs/images/board-edit.png) |
| **Your own board** | **The same board while it is changed** |
| ![List of alerts with severity, risk, status and the person who works on each](docs/images/alerts.png) | ![The assistant answers a question and names the events behind each sentence](docs/images/assistant.png) |
| **Alerts** with severity, risk and status | **Assistant** answers with event ids, times and sources |
| ![An attack chain that joins several alerts across ATT&CK tactics](docs/images/chain.png) | ![A case with its analysis, timeline, evidence and tasks](docs/images/case.png) |
| **Attack chain** across ATT&CK tactics | **Case** with analysis and evidence |
| ![The sample of a firewall: the user is unknown in each record, so the source is not ready](docs/images/onboarding-sample.png) | ![What is known about an address, with the state of each source](docs/images/intelligence.png) |
| **New source**: its sample lacks a field, so it is not ready | **What is known about a value**, with the state of each source |
| ![The library of 337 detection rules with their state](docs/images/detections.png) | ![ATT&CK coverage: which techniques have rules that work with the logs of now](docs/images/coverage.png) |
| **337 detection rules** | **ATT&CK coverage** with the logs of now |
| ![A proposal that raises the limit of a rule, with the comparison on past events, waiting for a second person](docs/images/proposal.png) | ![Hunting workspace with views, templates and searches over a long time](docs/images/hunting.png) |
| **Proposal**: a rule compared on past events before somebody approves it | **Hunting** |
| ![A ready playbook as a picture of its steps, beside the form for a dry run](docs/images/playbook.png) | ![A dry run of a ready playbook with invented answers](docs/images/playbook-dry-run.png) |
| **Playbook** as a picture | **Dry run** with invented answers |
| ![How far each approved obligation is met, and numbers that contradict each other](docs/images/compliance.png) | ![Controls with their state, what was found and how long it counts](docs/images/controls.png) |
| **Obligations**: how far each one is met, and which contradict each other | **Controls** that are measured once for all of them |
| ![An audit with its people, obligations, papers and samples](docs/images/audits.png) | ![Checkpoints of the audit log, and the result of the check](docs/images/audit-seal.png) |
| **Audit** with papers, samples and findings | **Seal of the audit log** |
| ![Catalog of reports with their Bengali names](docs/images/reporting.png) | ![A report with its state, sum, sentences and figures](docs/images/report.png) |
| **Catalog of reports** | **Report** with its state, sum and figures |
| ![A report whose title and headings are in Bengali](docs/images/report-bengali.png) | ![Designer for own reports with parts, lists and headings in two languages](docs/images/report-designer.png) |
| **Report in Bengali**: titles and headings | **Designer for reports** |
| ![Payments of a day: a number is missing in the logs](docs/images/payments.png) | ![A duty to tell an authority, with its time and history. Nothing is sent by OriSOC](docs/images/duties.png) |
| **Payments**: a number is missing in the logs of this day | **Duty to an authority** with its time. Nothing is sent by OriSOC. |
| ![State of each connection with its last message](docs/images/integrations.png) | ![Catalog of products that says for each one how far it was tested](docs/images/catalog.png) |
| **Integration health** | **Vendor catalog** with honest test states |
| ![OriSOC as an MCP server with five tools that only read, and the servers that it asks](docs/images/mcp.png) | ![A new role from one of 17 templates, with its rights](docs/images/roles.png) |
| **MCP and API** | **New role** from a template |
| ![Log search with a histogram and a table of events](docs/images/logs.png) | ![Accounts and computers with unusual behavior, with the reason for each score](docs/images/behavior.png) |
| **Log search** | **Behavior analysis** |
| ![What may leave for a language model, for each purpose](docs/images/ai-policy.png) | ![The same overview in the dark theme, which stays selectable](docs/images/overview-dark.png) |
| **What may leave for a language model** | **Dark theme** |

On a phone: [overview](docs/images/phone-overview.png), [alerts](docs/images/phone-alerts.png), [board](docs/images/phone-board.png), [controls](docs/images/phone-compliance.png), [assistant](docs/images/phone-assistant.png).
On a wall: [board](docs/images/board-wall.png). All 65 pictures were taken by [a program](scripts/screenshots.py) from the running console, and the [record](docs/images/manifest.json) says for each one the page, the role, the size and the version.
**All data on them are invented, and a picture is no proof that a product was connected.**

## Try it on your own computer

You need Docker with Compose 2.20 or newer, and about 6 GB of free memory.

```sh
./scripts/init-env.sh                 # creates .env with random secrets
docker compose up -d --build --wait
python3 scripts/demo_incident.py      # one attack in 14 steps, from the log line to the audit record
python3 scripts/bank_example.py       # payments of a bank that does not exist
python3 scripts/governance_example.py # its obligations, controls, audits, boards and reports
```

Open <http://127.0.0.1:8080>. The first start loads synthetic data: 17 days of logs with an intrusion, and 60
days of business events.

| Email | Role | Can do |
|---|---|---|
| `viewer@example.com` | viewer | Totals and dashboards, without names or addresses |
| `analyst@example.com` | analyst | Alerts, cases, logs, hunting, assets, and asking for response actions |
| `admin@example.com` | admin | Also rules, sources, inputs, approvals, users, roles, tenants and the audit log |

All three use the password `orisoc-demo-password`. These are public credentials: the API refuses to start with
them when `APP_ENV=production`.

`python3 scripts/smoke_test.py` checks the running stack from the outside. `python3 scripts/release_gate.py --syslog 127.0.0.1:5514` goes the whole way: from a source that nobody knew to a checked report.

## Install on Ubuntu Server 22.04 or 24.04

```sh
cd ansible
nano inventory/group_vars/local.yml   # orisoc_domain, orisoc_admin_email
sudo ./install.sh
```

This installs Docker, HTTPS, firewall rules, nightly encrypted backups and the platform, and then checks that
everything works. The [quick start](docs/QUICKSTART.md) shows each step, and
[Installation with Ansible](docs/ANSIBLE_DEPLOYMENT.md) every command.

## Or import the virtual appliance

An OVA with Ubuntu Server 24.04 and OriSOC installed, for VMware ESXi, Workstation and VirtualBox. Import it, start it,
and open the address that its console shows. It makes its own passwords, keys and certificate at its first start. See
the [appliance guide](docs/APPLIANCE_GUIDE.md).

## Documentation

| For | Read |
|---|---|
| Starting | [From an empty server to the first report](docs/GETTING_STARTED.md), [Quick start](docs/QUICKSTART.md), [Demonstration](docs/DEMO.md), [Feature matrix](docs/FEATURE_MATRIX.md), [Capability matrix](docs/CAPABILITY_MATRIX.md), [Release notes](docs/RELEASE_NOTES_0_7_0.md), [Upload to GitHub](docs/GITHUB_GUIDE.md) |
| Installing | [Step by step on Ubuntu 24.04](docs/DEPLOY_UBUNTU_24_04.md), [Proof of concept or production?](docs/PRODUCTION_READINESS.md), [Deployment guide](docs/DEPLOYMENT_GUIDE.md), [Docker](docs/DOCKER_DEPLOYMENT.md), [Virtual appliance](docs/APPLIANCE_GUIDE.md), [Ansible](docs/ANSIBLE_DEPLOYMENT.md), [Configuration](docs/CONFIGURATION.md), [Security hardening](docs/SECURITY_HARDENING.md) |
| Connecting | [Integration guide](docs/INTEGRATION_GUIDE.md), [Vendor catalog](docs/VENDOR_CATALOG.md), [Formats, protocols and inputs](docs/CONNECTOR_CATALOG.md), [Onboard a log source](docs/LOG_SOURCE_ONBOARDING.md), [Compatibility matrix](docs/COMPATIBILITY_MATRIX.md), [Normalizers](docs/NORMALIZER_GUIDE.md), [Kit for parsers](docs/PARSER_KIT.md), [Threat intelligence](docs/THREAT_INTELLIGENCE_GUIDE.md), [API](docs/API_DOCUMENTATION.md), [Contract of the API](docs/api/README.md), [API examples](docs/API_EXAMPLES.md), [MCP](docs/MCP_GUIDE.md) |
| Using | [Guide for analysts](docs/ANALYST_GUIDE.md), [Incident response](docs/INCIDENT_RESPONSE_GUIDE.md), [Playbooks](docs/PLAYBOOK_GUIDE.md), [Reports](docs/REPORTING_GUIDE.md), [Banking](docs/BANKING_GUIDE.md), [Access and evidence](docs/ACCESS_AND_EVIDENCE_GUIDE.md), [Threat hunting](docs/THREAT_HUNTING_GUIDE.md), [Assistant](docs/ASSISTANT_GUIDE.md) |
| Governing | [Compliance](docs/COMPLIANCE_GUIDE.md), [Guide for auditors](docs/AUDITOR_GUIDE.md), [Controls and obligations](docs/CONTROL_CATALOG.md), [Metrics](docs/METRIC_DICTIONARY.md), [Audits and reports, one by one](docs/AUDIT_AND_REPORT_COVERAGE.md), [Access matrix](docs/ACCESS_MATRIX.md), [SOC 2 register](docs/SOC2_REGISTER.md), [Example reports](docs/examples/README.md) |
| Detecting | [Detection rule guide](docs/DETECTION_RULE_GUIDE.md), [Rule catalog](docs/DETECTION_RULE_CATALOG.md), [AI engine](docs/AI_ENGINE_DOCUMENTATION.md), [Language models](docs/AI_INTEGRATION_GUIDE.md), [AI evaluation](docs/AI_EVALUATION_REPORT.md) |
| Running | [Operator runbook](docs/OPERATOR_RUNBOOK.md), [Guide for administrators](docs/ADMIN_GUIDE.md), [Backup and recovery](docs/BACKUP_RESTORE.md), [Databases on two servers](docs/HIGH_AVAILABILITY.md), [Upgrades](docs/UPGRADING.md), [Troubleshooting](docs/TROUBLESHOOTING.md) |
| Building | [System architecture](docs/SYSTEM_ARCHITECTURE.md), [Data model](docs/DATA_MODEL.md), [Implementation inventory](docs/IMPLEMENTATION_INVENTORY.md), [Test report](docs/TEST_REPORT.md), [Test report of the deployment](docs/DEPLOYMENT_TEST_REPORT.md), [Benchmark](docs/BENCHMARK.md), [Contributing](CONTRIBUTING.md) |

Built with Python 3.12, FastAPI, ClickHouse 26.8, PostgreSQL 18, scikit-learn, React, TypeScript, nginx, Docker
Compose and Ansible. Changes are in the [changelog](CHANGELOG.md).

## License

Apache License 2.0, see [LICENSE](LICENSE). The fonts in PDF reports are DejaVu, under
[their own license](backend/app/fonts/LICENSE_DEJAVU), and Noto Sans Bengali, under the [SIL Open Font License](backend/app/fonts/LICENSE_NOTO).
