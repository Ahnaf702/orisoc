# Vigitara

**An AI-powered SOC and SIEM that you host yourself.** Vigitara collects logs, brings them into one language,
finds attacks across all of them, and guides analysts from the alert to the closed case. Every score,
summary and answer shows the events behind it.

*Vigil*, the night watch, and *tara* (তারা), the star that one steers by.

![The security overview](docs/images/overview.png)

| | |
|---|---|
| **Collect** | Syslog, HTTPS, NetFlow, IPFIX, sFlow, SNMP traps, Kafka, NATS, SQL, files, FTP, VMware, web APIs. 19 formats from Linux, Windows, firewalls, databases and clouds, and your own without code. |
| **Detect** | 119 tested rules with ATT&CK techniques: thresholds, sequences across sources, first-time events. Behavior analysis finds what is unusual for a user, host or address, and says why. |
| **Investigate** | Search with its own simple language, hunting workspace, network map, timelines, cases with evidence, assets with their vulnerabilities |
| **Understand** | An assistant that keeps observations, hypotheses and recommendations apart. It works without a language model, and can use a local one. |
| **Respond** | Block, isolate, lock and notify. Simulated by default. Real actions need a second person, and a chain of audit records shows every step. |
| **Operate** | Several tenants, roles, reports, cold storage on S3, encrypted backups, remote collectors, monitoring, Ansible for Ubuntu Server |

The [feature matrix](docs/FEATURE_MATRIX.md) says honestly what is implemented, what is partial, and what was
only tested with simulated systems.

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

All three use the password `vigitara-demo`. These are public credentials: the API refuses to start with
them when `APP_ENV=production`.

`python3 scripts/smoke_test.py` checks the running stack from the outside.

## Install on Ubuntu Server 22.04 or 24.04

```sh
cd ansible
nano inventory/group_vars/local.yml   # vigitara_domain, vigitara_admin_email
sudo ./install.sh
```

This installs Docker, HTTPS, firewall rules, nightly encrypted backups and the platform, and then checks that
everything works. The [quick start](docs/QUICKSTART.md) shows each step, and
[Installation with Ansible](docs/ANSIBLE_DEPLOYMENT.md) every command.

## Documentation

| For | Read |
|---|---|
| Starting | [Quick start](docs/QUICKSTART.md), [Demonstration](docs/DEMO.md), [Feature matrix](docs/FEATURE_MATRIX.md), [Upload to GitHub](docs/GITHUB_GUIDE.md) |
| Installing | [Deployment guide](docs/DEPLOYMENT_GUIDE.md), [Ansible](docs/ANSIBLE_DEPLOYMENT.md), [Configuration](docs/CONFIGURATION.md), [Security hardening](docs/SECURITY_HARDENING.md) |
| Connecting | [Connector catalog](docs/CONNECTOR_CATALOG.md), [Threat intelligence](docs/THREAT_INTELLIGENCE_GUIDE.md), [API](docs/API_DOCUMENTATION.md) |
| Using | [Guide for analysts](docs/ANALYST_GUIDE.md), [Incident response](docs/INCIDENT_RESPONSE_GUIDE.md), [Detection rules](docs/DETECTION_RULE_CATALOG.md), [AI engine](docs/AI_ENGINE_DOCUMENTATION.md) |
| Running | [Guide for administrators](docs/ADMIN_GUIDE.md), [Backup and recovery](docs/BACKUP_RESTORE.md), [Upgrades](docs/UPGRADING.md), [Troubleshooting](docs/TROUBLESHOOTING.md) |
| Building | [System architecture](docs/SYSTEM_ARCHITECTURE.md), [Data model](docs/DATA_MODEL.md), [Benchmark](docs/BENCHMARK.md), [Contributing](CONTRIBUTING.md) |

Built with Python 3.12, FastAPI, ClickHouse 26.8, PostgreSQL 18, scikit-learn, React, TypeScript, nginx, Docker
Compose and Ansible. Changes are in the [changelog](CHANGELOG.md).

## License

Apache License 2.0, see [LICENSE](LICENSE). The fonts in PDF reports are DejaVu, under
[their own license](backend/app/fonts/LICENSE_DEJAVU).
