# Eventscope

A self-hosted security operations platform (SOC and SIEM) with event analytics, on ClickHouse. It
collects logs, brings them into one format, finds attacks across sources, and raises alerts. Analysts
search, investigate and ask questions in plain English in one web app. Every answer and summary shows
the queries behind it.

**Security**

- **Collect** syslog over UDP, TCP and TLS, and JSON or text over HTTPS. Logs wait on disk while the
  database is down.
- **Understand** 17 formats from Linux, Windows, firewalls, network devices, web servers, databases,
  AWS, Microsoft, Google Cloud and Okta. Add your own format in the web app, without code.
- **Detect** with 16 rules for thresholds, sequences across sources and first-time behavior. Write and
  test more in the web app.
- **Investigate** alerts with their events, related alerts, notes and history. Look values up in
  OpenCTI and VirusTotal.
- **Report** alerts, response times and top sources for any period, on screen, as CSV or as PDF.

**Analytics**

- **Import** business and application events as JSON, NDJSON or CSV, checked against schemas.
- **Dashboards**, an event explorer, saved views and CSV export.

**Both**

- **Ask** turns questions into read-only SQL. It works offline with built-in rules, or with a language
  model of your choice.
- Roles, an audit log, query limits, backups, and an Ansible installation for Ubuntu Server.

Stack: Python 3.12, FastAPI, ClickHouse 26.8 LTS, React, TypeScript, Docker Compose, Ansible.

## Install on Ubuntu Server 22.04 or 24.04

```sh
cd eventscope/ansible
cp vars.example.yml vars.yml          # set the domain and the administrator
sudo ./install.sh
```

This installs Docker, HTTPS, the firewall rules, a daily backup and the platform itself, and then
checks that everything works. Read the [quick start](docs/QUICKSTART.md) for a fresh server.

## Try it on your own computer

You need Docker with Compose 2.20 or newer, and about 6 GB of free memory.

```sh
./scripts/init-env.sh                 # creates .env with random secrets
docker compose up -d --build
```

Open <http://127.0.0.1:8080>. The first start loads 60 days of synthetic business events, and three
days of security logs with a simulated intrusion. The alerts appear within two minutes.

| Email | Role | Can do |
|---|---|---|
| `viewer@example.com` | viewer | Dashboards, and security totals without names or addresses |
| `analyst@example.com` | analyst | Also alerts, logs, look-ups, exports, Ask and imports |
| `admin@example.com` | admin | Also rules, log sources, indicators, users, schemas and the audit log |

All three use the password in `DEMO_PASSWORD`, which is `eventscope-demo` by default. These are public
credentials. The API refuses to start with them when `APP_ENV=production`.

**Things to try**

1. Open the critical alert "Successful logon after brute force", and select Write summary.
2. Under Logs, search for `src_ip:203.0.113.45`, then open an event and use Only this or Without.
3. Send a line of your own, and find it under Logs:
   `logger --server 127.0.0.1 --port 5514 --udp "Hello from $(hostname)"`
4. Under Ask, try `Failed logons by source IP in the last 24 hours` or
   `Revenue per day in the last 30 days`.

`python3 scripts/smoke_test.py` runs 26 checks against the demo.

## Documentation

| For | Read |
|---|---|
| Installing | [Quick start](docs/QUICKSTART.md), [Installation](docs/INSTALLATION.md), [Configuration](docs/CONFIGURATION.md) |
| Connecting | [Log sources](docs/LOG_SOURCES.md), [Integrations](docs/INTEGRATIONS.md), [Detections](docs/DETECTIONS.md) |
| Using | [Guide for analysts](docs/ANALYST_GUIDE.md), [Guide for administrators](docs/ADMIN_GUIDE.md) |
| Running | [Upgrades](docs/UPGRADING.md), [Backup and recovery](docs/BACKUP.md), [Troubleshooting](docs/TROUBLESHOOTING.md) |
| Building | [Architecture](docs/ARCHITECTURE.md), [Data model](docs/DATA_MODEL.md), [Security](docs/SECURITY.md), [Development](docs/DEVELOPMENT.md), [Benchmark](docs/BENCHMARK.md) |

Changes are in the [changelog](CHANGELOG.md).

## License

Apache License 2.0, see [LICENSE](LICENSE).
