# Docker deployment guide

OriSOC with Docker Compose, for a trial or for a server that you look after yourself. For Ubuntu servers in daily use,
[Ansible](ANSIBLE_DEPLOYMENT.md) does all of this and more: firewall, backup, start at boot, rollback.

- [Before you start](#before-you-start)
- [Try it](#try-it)
- [For real data](#for-real-data)
- [Files and variants](#files-and-variants)
- [Services](#services)
- [Everyday commands](#everyday-commands)
- [Behind a proxy, or with an own CA](#behind-a-proxy-or-with-an-own-ca)

## Before you start

| | |
|---|---|
| Docker | With Compose 2.20 or newer: `docker compose version` |
| Computer | 2 cores and 4 GB of memory for a trial. See [size of the server](DEPLOYMENT_GUIDE.md#size-of-the-server). |
| Disk | 10 GB for the images, and space for the logs |
| Internet | For the first build: Docker Hub, PyPI and npm. [Without it](DEPLOYMENT_GUIDE.md#without-the-internet), carry the images over. |
| Processor | x86-64. arm64 should work and was never tested. |

## Try it

```sh
git clone https://github.com/YOUR-ACCOUNT/orisoc.git && cd orisoc
./scripts/init-env.sh                    # creates .env with random secrets
docker compose up -d --build --wait      # the first build takes some minutes
python3 scripts/smoke_test.py            # checks everything from the outside
```

Open <http://127.0.0.1:8080> and sign in as `analyst@example.com` with `orisoc-demo-password`. The other demo accounts
are `viewer@example.com` and `admin@example.com`.

The demo data holds invented attacks. To see one incident from the log line to the audit record:

```sh
python3 scripts/demo_incident.py
```

To delete everything again: `docker compose down --volumes`.

## For real data

**1. Settings.** Change these values in `.env` before the first start:

```sh
APP_ENV=production
COOKIE_SECURE=true
SEED_DEMO_USERS=false
SEED_SAMPLE_DATA=false
COMPOSE_FILE=docker-compose.yml:docker-compose.tls.yml
PUBLIC_URL=https://soc.company.example
HTTP_BIND=0.0.0.0
HTTP_PORT=80
SYSLOG_BIND=0.0.0.0
SYSLOG_PORT=514
SNMP_TRAP_PORT=162
SYSLOG_TLS_CERT=/certs/server.crt
SYSLOG_TLS_KEY=/certs/server.key
```

[Configuration](CONFIGURATION.md) explains every setting.

**2. Certificate.** Put `server.crt` (with the chain) and `server.key` into `certs/`, readable for the group 10001:

```sh
sudo chgrp 10001 certs/server.crt certs/server.key && sudo chmod 640 certs/server.crt certs/server.key
```

**3. Start, and create the first administrator:**

```sh
docker compose up -d --build --wait
docker compose run --rm -it backend python -m app.cli.create_admin you@company.example "Your Name"
./scripts/verify.sh
```

**4. What Compose does not do for you:**

| | |
|---|---|
| Firewall | Docker opens published ports before UFW sees the traffic. Limit 514, 2055, 6343 and 162 to your devices in the chain `DOCKER-USER`, or in the network. |
| Lost UDP messages | `echo 'net.core.rmem_max = 33554432' \| sudo tee /etc/sysctl.d/60-orisoc.conf && sudo sysctl --system` |
| Backup | A daily job: `BACKUP_PASSPHRASE_FILE=/root/orisoc-passphrase ./scripts/backup.sh /mnt/backup`. See [Backup](BACKUP_RESTORE.md). |
| `.env` | Holds every secret. Keep a copy in your password manager, above all of `CREDENTIALS_KEY`. |
| Updates | [Upgrades](UPGRADING.md#with-compose-only) |

## Files and variants

`COMPOSE_FILE` in `.env` lists the files that are used, separated by `:`.

| File | Adds |
|---|---|
| `docker-compose.yml` | Everything that is needed |
| `docker-compose.tls.yml` | HTTPS on port 443 |
| `docker-compose.remote.yml` | ClickHouse over TLS for remote collectors |
| `docker-compose.collector.yml` | Alone on another server: only a collector |
| `docker-compose.cold-s3.yml`, `docker-compose.cold-local.yml` | Cold storage |
| `docker-compose.local-ai.yml` | A [language model on this server](AI_INTEGRATION_GUIDE.md#a-model-on-this-server) |
| `docker-compose.test.yml` | Databases for the tests of developers. Never use it for data. |

`COMPOSE_PROFILES=monitoring` starts Prometheus and Grafana as well.

## Services

```mermaid
flowchart LR
    browser["Browser, agents"] --> frontend["frontend<br/>nginx"]
    devices["Devices"] --> collector
    frontend --> backend
    backend & collector & detector & inputs --> databases[("clickhouse<br/>postgres")]
    inputs --> apis["APIs, databases,<br/>queues of others"]
    migrate["migrate, once"] --> databases
    seed["seed, once,<br/>demo data"] --> databases
```

| Service | Does | Memory limit |
|---|---|---|
| `clickhouse` | Events, alerts, indicators, audit log | `CLICKHOUSE_MEMORY`, 4 GB |
| `postgres` | Cases, assets, settings, response, assistant | `POSTGRES_MEMORY`, 1 GB |
| `migrate` | Creates and changes tables, then ends | |
| `seed` | Demo accounts and data, only when asked for, then ends | |
| `backend` | API and assistant | 1 GB |
| `collector` | Syslog, flows, SNMP traps | 1 GB |
| `detector` | Rules, chains, behavior, retention | 1 GB |
| `inputs` | Reads from other systems, tests connections | 1 GB |
| `frontend` | Web console and TLS | |

The images run without root and with a read-only file system. The databases publish no port. Only `frontend` and
`collector` can be reached from outside.

| Volume | Holds |
|---|---|
| `orisoc_clickhouse_data`, `orisoc_postgres_data` | All data |
| `orisoc_collector_spool` | Events that wait while ClickHouse is away |

## Everyday commands

```sh
docker compose ps                              # is everything healthy?
docker compose logs -f --tail 100 collector    # what does it say?
docker compose restart inputs                  # after a new plugin or a new file in secrets/
docker compose up -d                           # after a change of .env
docker compose exec clickhouse clickhouse-client --user ch_admin --password   # asks for it
./scripts/verify.sh                            # checks the installation
docker stats --no-stream                       # memory and processor
```

[Troubleshooting](TROUBLESHOOTING.md) has the usual problems.

## Behind a proxy, or with an own CA

Building needs the internet. Behind a proxy, set it for Docker itself, and pass it to the build:

```sh
docker compose build --build-arg HTTPS_PROXY=http://proxy.company.example:3128
```

When the proxy opens TLS connections, the build does not trust its certificate. Make base images that do, and name them:

```sh
printf 'FROM python:3.12-slim\nCOPY company-ca.crt /usr/local/share/ca-certificates/\nRUN update-ca-certificates\nENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt\n' > /tmp/ca/Dockerfile
docker build -t local/python-ca /tmp/ca
docker compose build --build-arg PYTHON_IMAGE=local/python-ca backend
```

`NODE_IMAGE` and `NGINX_IMAGE` do the same for the web console. The names and versions of the original images are at the
top of `backend/Dockerfile` and `frontend/Dockerfile`.

**Inputs behind a proxy.** Set `HTTPS_PROXY` for the services `inputs` and `backend` in a file
`docker-compose.override.yml`, which Git ignores. When `COMPOSE_FILE` is set in `.env`, add the file there too:

```yaml
services:
  inputs:
    environment: {HTTPS_PROXY: "http://proxy.company.example:3128", NO_PROXY: "clickhouse,postgres,10.0.0.0/8"}
```
