# Changelog

## 0.2.0

Eventscope becomes a SOC and SIEM platform. The analytics features stay as they were.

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
