# Changelog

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
  [Upgrades](docs/UPGRADING.md#from-02-eventscope-to-03-vigitara).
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
