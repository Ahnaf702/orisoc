# Deployment guide

- [Which way](#which-way)
- [Size of the server](#size-of-the-server)
- [Ports](#ports)
- [Option A: one server](#option-a-one-server)
- [Option B: several servers](#option-b-several-servers)
- [Cold storage](#cold-storage)
- [Several tenants](#several-tenants)
- [Monitoring](#monitoring)
- [Without the internet](#without-the-internet)

## Which way

| You want | Use |
|---|---|
| To try it on a laptop | [Docker Compose](DOCKER_DEPLOYMENT.md), with demo data |
| A server for your logs | [Step by step on Ubuntu 24.04](DEPLOY_UBUNTU_24_04.md), or the [reference for Ansible](ANSIBLE_DEPLOYMENT.md) |
| To collect at several sites, or handle more than one server can | [Option B](#option-b-several-servers) |

## Size of the server

| | Trial | Up to 500 events/s | Up to 2,000 events/s |
|---|---|---|---|
| CPU cores | 2 | 4 | 8 |
| Memory | 4 GB, 6 GB with monitoring | 16 GB | 32 GB |
| Disk, 90 days | 20 GB | 600 GB SSD | 2.4 TB SSD |
| Network | any | 100 Mbit/s | 1 Gbit/s |
| `CLICKHOUSE_MEMORY` | 2g | 8g | 16g |

**These are estimates, not measurements.** They assume 150 bytes per event on disk, twice what the
[benchmark](BENCHMARK.md) needed for its regular data. What was measured on 2 cores and 8 GB is one
collector with 8,600 events a second for half a minute, and 315 rules over 5 million stored events, which took 4 of
every 60 seconds. Read
your own size after some days:

```sh
sudo orisoc exec clickhouse sh -c 'clickhouse-client --password "$CLICKHOUSE_PASSWORD" --user "$CLICKHOUSE_USER" \
  --query "SELECT formatReadableSize(sum(bytes_on_disk)), sum(rows) FROM system.parts WHERE active AND table = '\''security_events'\''"'
```

A backup needs as much space as the data. Each nightly one is a full copy, and 14 are kept by default, so set
`orisoc_backup_keep_days` lower when you have much data.

## Ports

| Port | For | Open to |
|---|---|---|
| 443 tcp | Web app, API, logs over HTTPS | Analysts, agents |
| 80 tcp | Redirect to 443 | The same |
| 514 udp, tcp | Syslog, readable on the network | Your devices |
| 6514 tcp | Syslog over TLS | Your devices |
| 2055 udp | NetFlow and IPFIX | Routers, switches |
| 6343 udp | sFlow | Switches |
| 162 udp | SNMP traps | Your devices |
| 5163 udp | SNMP version 3 traps, only with that input | Your devices |
| 8443 tcp | ClickHouse over TLS, only with remote collectors | The collector servers |
| 3000 tcp | Grafana, on 127.0.0.1 only | Use an SSH tunnel |

ClickHouse and PostgreSQL publish no other port. Docker opens published ports before UFW sees the traffic,
so a rule in UFW does not close them. The Ansible installation writes its rules into Docker's own chain.

## Option A: one server

```mermaid
flowchart TB
    subgraph server["One Ubuntu server, Docker Compose"]
        nginx --> backend
        backend & detector & collector & inputs --> databases[("ClickHouse<br/>PostgreSQL")]
    end
    logs["Logs"] --> collector
    people["Analysts"] --> nginx
    server --> backup["Backup on another system"]
```

For laboratories, demonstrations, and organizations that accept an interruption when a server fails.

### With Ansible

Follow [the Ansible guide](ANSIBLE_DEPLOYMENT.md). It sets up Docker, certificate, firewall, backup and
start at boot.

### With Docker Compose

Follow [the Docker guide](DOCKER_DEPLOYMENT.md), for a trial with demo data or for a server that you look after yourself.

## Option B: several servers

```mermaid
flowchart TB
    subgraph branch1["Branch 1"]
        c1["collector<br/>disk spool"]
    end
    subgraph branch2["Branch 2"]
        c2["collector<br/>disk spool"]
    end
    subgraph central["Central server"]
        nginx --> b1["backend 1"] & b2["backend 2"]
        d1["detector, leader"]
        d2["detector, standby"]
        ch[("ClickHouse")]
        pg[("PostgreSQL")]
    end
    s3[("S3 storage<br/>older events")]
    devices1["Devices"] --> c1
    devices2["Devices"] --> c2
    c1 & c2 -->|"TLS, port 8443,<br/>account that can only add"| ch
    ch --- s3
```

| Part | Status |
|---|---|
| Collectors on servers of their own, over TLS | Implemented. An outage of the central server was tested: nothing was lost. |
| Two or more backends behind nginx | Implemented, on one server |
| Two detectors, the standby takes over | Implemented, on one server |
| Older events on S3-compatible storage | Implemented, tested with SeaweedFS |
| Kafka or NATS in front | Implemented as [inputs](CONNECTOR_CATALOG.md#inputs) |
| Both databases on two servers | [Optional](HIGH_AVAILABILITY.md). Tested on one computer. |
| ClickHouse with shards | Planned |
| Load balancer in front of several web servers | Not tested |

So the web app, the detection and the collection survive the failure of a process, but in an ordinary installation
**the databases run on one server**. If that server fails, collectors keep their logs, and you restore a
[backup](BACKUP_RESTORE.md) on another one. When that takes too long, look at
[databases on two servers](HIGH_AVAILABILITY.md).

### Remote collectors with Ansible

1. In `ansible/inventory/hosts.ini`, list the servers under `[collectors]`.
2. In `group_vars/local.yml`, allow them:

   ```yaml
   orisoc_collector_networks: [10.1.0.5, 10.2.0.5]
   ```

3. Run both parts:

   ```sh
   ansible-playbook -i inventory/hosts.ini playbooks/configure.yml
   ansible-playbook -i inventory/hosts.ini playbooks/release.yml
   ansible-playbook -i inventory/hosts.ini playbooks/collectors.yml
   ```

Each collector appears under Log sources, Services. Its account can add events and read formats and
indicators, and nothing else.

Without Ansible, follow the comments in `docker-compose.remote.yml` (central server) and
`docker-compose.collector.yml` (collector).

### More processes on the central server

```sh
docker compose up -d --scale backend=2 --scale detector=2
```

A second backend helps with many simultaneous users, a second detector only against failure. Most of
the work is done by ClickHouse, so give the server more memory and cores first.

## Cold storage

Events older than some weeks are rarely searched. Move them to cheaper storage:

```sh
# .env, or orisoc_settings with Ansible
COLD_STORAGE_AFTER_DAYS=30
COLD_S3_ENDPOINT=https://s3.example.com/bucket/orisoc/
COLD_S3_ACCESS_KEY=...
COLD_S3_SECRET_KEY=...
COMPOSE_FILE=docker-compose.yml:docker-compose.tls.yml:docker-compose.cold-s3.yml
```

With Ansible, set `orisoc_compose_files: [docker-compose.cold-s3.yml]` instead of the last line, and put
the keys into `vault.yml`. For a second disk, use `docker-compose.cold-local.yml` and `COLD_DIR`.

- Whole weeks move, when their newest event is old enough. Searches work the same and take longer.
- When the storage cannot be reached, searches in recent days still work.
- **The files in the bucket cannot be read without ClickHouse's own data.** The bucket is not a backup.
- To stop, set the days to 0 and keep the Compose file: data that has moved stays where it is.

## Several tenants

```sh
sudo orisoc run --rm migrate python -m app.cli.tenants add acme "Acme Ltd" --eps 500
```

This creates the databases and accounts of the tenant. A tenant that was registered in the web app
under Admin, Tenants waits as "pending" until `sudo orisoc run --rm migrate` has run. Then switch to it
at the top of the page, and create its first administrator under Admin.

## Monitoring

`COMPOSE_PROFILES=monitoring` (with Ansible: `orisoc_monitoring: true`) starts Prometheus and Grafana with a
ready dashboard and ten alert rules, for example for logs that wait on disk, a full disk, a failing input
or no events at all. Grafana listens on 127.0.0.1 only:

```sh
ssh -L 3000:127.0.0.1:3000 siem.company.example      # then open http://127.0.0.1:3000
sudo grep GRAFANA_ADMIN_PASSWORD /etc/orisoc/orisoc.env
```

Alertmanager sends problems to `MONITORING_EMAIL_TO` and `MONITORING_WEBHOOK_URL`, see
[problems of the platform](ADMIN_GUIDE.md#problems-of-the-platform-itself). A server cannot report its own failure, so also check
`https://siem.company.example/` from another system.

## Without the internet

Nothing needs the internet while it runs: no fonts, scripts, licenses or updates are loaded. Only the
installation downloads images and packages. For a closed network, build on a connected machine and carry
the images over:

```sh
docker compose build && docker compose pull --ignore-buildable
docker save $(docker compose config --images | sort -u) | gzip > orisoc-images.tar.gz
# on the closed server, with Docker installed and this folder copied:
gunzip -c orisoc-images.tar.gz | docker load
docker compose up -d --no-build
```

Import indicators and vulnerability lists as files. For the assistant, run a model server inside the
network, or use the built-in rules. This way was not tested as a whole.
