# OriSOC

[![CI](https://github.com/Ahnaf702/orisoc/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahnaf702/orisoc/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.6.0--rc-informational)
![License](https://img.shields.io/github/license/Ahnaf702/orisoc)

**AI-Powered Security Operations Center.** A SOC and SIEM that you host yourself. OriSOC collects logs, brings them into
one language, finds attacks across all of them, and guides analysts from the alert to the closed case. Every score,
summary and answer shows the events behind it.

![The security overview](docs/images/overview.png)

| | |
|---|---|
| **Connect** | A catalog of 466 products of 295 vendors, which says for each one how far it was tested. Syslog, HTTPS, webhooks, NetFlow, IPFIX, sFlow, SNMP up to version 3, Kafka, NATS, nine kinds of databases, files, FTP, VMware, and any web API with JSON. Encrypted credentials, connection tests, and one page for the health of all. |
| **Normalize** | 126 versioned normalizers from Linux, Windows, firewalls, endpoints, identity, databases, clouds and payment systems, and your own without code |
| **Detect** | 337 tested rules with ATT&CK techniques: thresholds, sequences across sources, first-time events, and things that did not happen. Behavior analysis finds what is unusual, and says why. Attack chains join alerts into one story. Changes to rules can be compared on past events, tried silently, and approved by a second person. |
| **Investigate** | Search with its own simple language, hunting workspace, network map, timelines, cases with evidence, assets with their vulnerabilities |
| **Ask** | An assistant that answers in plain English with evidence: event ids, times and sources. It keeps what was observed apart from what it may mean. It works without a language model, and can use several, local or hosted, under a policy that you set. Names and free text stay inside. |
| **Respond** | Block, isolate, lock and notify. Simulated by default. Real actions need a second person, and a chain of audit records shows every step. |
| **Automate** | Playbooks with branches, questions to people and a way to undo. Tasks, duty, handovers, and tickets in both directions. |
| **Govern** | Rights for a time, reviews, limits for sources and fields, compartments, exports with a second person |
| **Prove** | Holds that outlive the retention, signed packages that anybody can check, tests of controls with samples, service levels, and a file for the auditor |
| **For banks** | Payment events without card numbers and secrets, 22 rules for payments, and a daily answer to "is anything missing?" |
| **Operate** | Several tenants, roles, second factor, single sign-on with OpenID Connect and SAML, LDAP, passkeys, messages by mail, cold storage on S3, encrypted backups, remote collectors, monitoring that watches itself, Ansible for Ubuntu Server, and an optional cluster |

**Version 0.6.0 is a release candidate.** It passes its own tests on one machine. It has not yet met real devices, a system of a
bank, a commercial identity provider, a real mail server or a real load. Read [proof of concept or production?](docs/PRODUCTION_READINESS.md)
before you rely on it.

The [feature matrix](docs/FEATURE_MATRIX.md) says honestly what is implemented, what is partial, and what was
only tested with simulated systems. Most commercial products in the catalog were never connected, because no account
or device was available.

![The assistant with its evidence](docs/images/assistant.png)

## Screenshots

| | |
|---|---|
| ![Alerts](docs/images/alerts.png) | ![Assistant](docs/images/assistant.png) |
| **Alerts** with severity, risk and status | **Assistant** answers with event ids, times and sources |
| ![Attack chain](docs/images/chain.png) | ![Case](docs/images/case.png) |
| **Attack chain** across ATT&CK tactics | **Case** with analysis and evidence |
| ![Integrations](docs/images/integrations.png) | ![Catalog](docs/images/catalog.png) |
| **Integration health** | **Vendor catalog** with honest test states |
| ![Detections](docs/images/detections.png) | ![ATT&CK coverage](docs/images/coverage.png) |
| **337 detection rules** | **ATT&CK coverage** |
| ![Proposal](docs/images/proposal.png) | ![Service levels](docs/images/service-levels.png) |
| **Proposals**: a rule compared on past events before somebody approves it | **Service levels** |
| ![Logs](docs/images/logs.png) | ![Similar events](docs/images/clusters.png) |
| **Log search** | **Hunting**: groups of similar events |
| ![Behavior](docs/images/behavior.png) | ![Light theme](docs/images/overview-light.png) |
| **Behavior analysis** | **Light theme** |
| ![Payments](docs/images/payments.png) | ![Assurance](docs/images/assurance.png) |
| **Payments**: number 45 is missing in the logs of this day | **Assurance**: a control, and what is missing for it |
| ![Draft](docs/images/draft.png) | ![Playbook](docs/images/playbook.png) |
| **Drafts** with facts, possible explanations and evidence | **Playbook** that waits for an answer |
| ![Boards](docs/images/boards.png) | ![Holds](docs/images/holds.png) |
| **Boards** of your own | **Holds** that outlive the retention |
| ![Sign-in](docs/images/sign-in.png) | ![Policy for language models](docs/images/ai-policy.png) |
| **Second factor and single sign-on** | **What may leave for a language model** |

On a phone: [overview](docs/images/phone-overview.png), [alerts](docs/images/phone-alerts.png), [assistant](docs/images/phone-assistant.png).
All screenshots show invented demo data.

## Try it on your own computer

You need Docker with Compose 2.20 or newer, and about 6 GB of free memory.

```sh
./scripts/init-env.sh                 # creates .env with random secrets
docker compose up -d --build --wait
python3 scripts/demo_incident.py      # one attack in 14 steps, from the log line to the audit record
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

`python3 scripts/smoke_test.py` checks the running stack from the outside.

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
| Starting | [Quick start](docs/QUICKSTART.md), [Demonstration](docs/DEMO.md), [Feature matrix](docs/FEATURE_MATRIX.md), [Capability matrix](docs/CAPABILITY_MATRIX.md), [Release notes](docs/RELEASE_NOTES_0_6_0.md), [Upload to GitHub](docs/GITHUB_GUIDE.md) |
| Installing | [Step by step on Ubuntu 24.04](docs/DEPLOY_UBUNTU_24_04.md), [Proof of concept or production?](docs/PRODUCTION_READINESS.md), [Deployment guide](docs/DEPLOYMENT_GUIDE.md), [Docker](docs/DOCKER_DEPLOYMENT.md), [Virtual appliance](docs/APPLIANCE_GUIDE.md), [Ansible](docs/ANSIBLE_DEPLOYMENT.md), [Configuration](docs/CONFIGURATION.md), [Security hardening](docs/SECURITY_HARDENING.md) |
| Connecting | [Integration guide](docs/INTEGRATION_GUIDE.md), [Vendor catalog](docs/VENDOR_CATALOG.md), [Formats, protocols and inputs](docs/CONNECTOR_CATALOG.md), [Onboard a log source](docs/LOG_SOURCE_ONBOARDING.md), [Normalizers](docs/NORMALIZER_GUIDE.md), [Threat intelligence](docs/THREAT_INTELLIGENCE_GUIDE.md), [API](docs/API_DOCUMENTATION.md), [API examples](docs/API_EXAMPLES.md) |
| Using | [Guide for analysts](docs/ANALYST_GUIDE.md), [Incident response](docs/INCIDENT_RESPONSE_GUIDE.md), [Banking](docs/BANKING_GUIDE.md), [Access and evidence](docs/ACCESS_AND_EVIDENCE_GUIDE.md), [Compliance](docs/COMPLIANCE_GUIDE.md), [SOC 2 register](docs/SOC2_REGISTER.md), [Threat hunting](docs/THREAT_HUNTING_GUIDE.md), [Assistant](docs/ASSISTANT_GUIDE.md) |
| Detecting | [Detection rule guide](docs/DETECTION_RULE_GUIDE.md), [Rule catalog](docs/DETECTION_RULE_CATALOG.md), [AI engine](docs/AI_ENGINE_DOCUMENTATION.md), [Language models](docs/AI_INTEGRATION_GUIDE.md), [AI evaluation](docs/AI_EVALUATION_REPORT.md) |
| Running | [Operator runbook](docs/OPERATOR_RUNBOOK.md), [Guide for administrators](docs/ADMIN_GUIDE.md), [Backup and recovery](docs/BACKUP_RESTORE.md), [Databases on two servers](docs/HIGH_AVAILABILITY.md), [Upgrades](docs/UPGRADING.md), [Troubleshooting](docs/TROUBLESHOOTING.md) |
| Building | [System architecture](docs/SYSTEM_ARCHITECTURE.md), [Data model](docs/DATA_MODEL.md), [Implementation inventory](docs/IMPLEMENTATION_INVENTORY.md), [Test report](docs/TEST_REPORT.md), [Test report of the deployment](docs/DEPLOYMENT_TEST_REPORT.md), [Benchmark](docs/BENCHMARK.md), [Contributing](CONTRIBUTING.md) |

Built with Python 3.12, FastAPI, ClickHouse 26.8, PostgreSQL 18, scikit-learn, React, TypeScript, nginx, Docker
Compose and Ansible. Changes are in the [changelog](CHANGELOG.md).

## License

Apache License 2.0, see [LICENSE](LICENSE). The fonts in PDF reports are DejaVu, under
[their own license](backend/app/fonts/LICENSE_DEJAVU).
