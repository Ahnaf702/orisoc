# Databases on two servers

One server is the default, and right for most installations: with tested backups, a new server is back within an hour or
two. Use this page when nobody may wait that long. It needs three computers and somebody who knows both databases.

## What it protects

| Fails | What happens | Somebody has to act |
|---|---|---|
| One ClickHouse server | All services change to the other one by themselves. No event is lost or comes twice. | Repair it. It fills its gaps by itself. |
| One keeper | Nothing | Repair it |
| Two keepers | Reading works. Writing waits: the collector keeps events on its disk. ClickHouse cannot start. | Yes |
| The PostgreSQL server that takes writes | Events are still received and stored. Sign-in, cases and rules wait. | **Yes**, one command, see below |
| The PostgreSQL copy | Nothing | Repair it |
| The detector | A second one, if you start one, takes over within a minute | No |
| The server with the collector, the web app or the proxy | They are gone until you start them elsewhere | Yes |

**It does not protect** from a deleted event, a wrong command or an attacker: both copies follow. Keep making
[backups](#backups). The collector, the web app and the monitoring are on one server in these files. For more, start the
collector on several and let your devices send to two addresses, or put a load balancer of your own before them.

## What was measured

31 December 2026 with version 0.5.0 and 1 January 2027 with 0.6.0 and 0.7.0, on **one** computer with 2 processors and 8 GB, with `high-availability/test.py`. The containers were
killed while 100 events were written every 50 ms.

| | |
|---|---|
| ClickHouse server killed: longest time without a stored batch | 0.4 to 10.6 seconds in six tries |
| It came back: its copy was complete after | less than 1 second |
| 28,700 events accepted: found, different, and in the hourly figures, on each server | 28,700, 28,700, 28,700 |
| PostgreSQL: from the decision until cases were stored again | 2.8 seconds |
| Cases accepted, and found after the failover of PostgreSQL | First test 394 and 394, **second test 387 and 386: the last one before the crash was lost**, third test 400 and 400 |
| Found after the planned way back | The same number |
| Two detectors: at work before and after | 1, 1 |
| Demo data moved from one server into the cluster, and from a cluster into a new one | the same events, alerts, cases and assets on each server |
| All services against the cluster, with one of each database gone | `scripts/verify.sh` and `scripts/smoke_test.py` pass |

**Not tested:** three real computers, a network that breaks in the middle, a computer that loses power, slow lines between
sites, large amounts of data, and weeks of use. A computer that is off does not refuse a connection, so each attempt to
reach it takes up to 5 seconds. Try your own setup before you rely on it.

## Set it up

Computers 1 and 2 need the memory and the disk of a [single server](DEPLOYMENT_GUIDE.md#size-of-the-server). Computer 3 needs 1 GB.

| Computer | Services |
|---|---|
| 1 | `clickhouse1`, `postgres1`, `keeper1`, and the services of OriSOC |
| 2 | `clickhouse2`, `postgres2`, `keeper2` |
| 3 | `keeper3` |

1. Give the three a **private, encrypted network** where they find each other by these names, for example an encrypted
   overlay network of Docker with the name in `HA_NETWORK`. The copies themselves are sent without encryption.
2. Copy the same release and the same `.env` to each, and add to `.env`:

   ```sh
   COMPOSE_FILE=docker-compose.yml:docker-compose.cluster.yml
   CLUSTER_SECRET=...            # openssl rand -hex 24
   REPLICATION_PASSWORD=...      # openssl rand -hex 24
   ```

   Behind TLS, keep `docker-compose.tls.yml` in the list too.
3. Start the databases. On one computer, to try it:

   ```sh
   docker compose -f high-availability/compose.yml --env-file .env up -d --wait
   ```

   On three, start only the services of each one, keepers first:
   `docker compose -f high-availability/compose.yml --env-file .env up -d --no-deps keeper1`, and so on.
4. On computer 1: `docker compose up -d`, then `./scripts/verify.sh`.

The Ansible playbooks install one server and do not know this setup.

## Move an existing server

Nothing on the old server is changed, so it is also the way back.

1. Bring the old server to the same version as the new one.
2. Back it up: `./scripts/backup.sh`. Then stop its services, but keep its volumes.
3. Start the empty databases of the cluster, as above, but not yet OriSOC.
4. `./scripts/restore.sh FILE --yes`. The tables are made anew as replicated ones, and get the data of the backup.
5. `./high-availability/status.sh` until no parts are left to copy, then `./scripts/verify.sh`.

What arrives between steps 2 and 4 is missing unless your devices send it again. Back: start the old server again.

## When the server of PostgreSQL that takes writes is gone

There is no automatic failover. With two servers, neither can know whether the other is dead or only out of reach, and
two that both take writes would tear cases apart. So a person decides:

```sh
./high-availability/postgres-failover.sh status
./high-availability/postgres-failover.sh promote postgres2
```

`promote` first stops the old server, and refuses if it cannot. When the whole computer is gone, turn its power off
yourself, and only then run it with `FENCED=yes` before the command. The services find the new server by themselves.

The copy follows without delaying the first server, so the last changes before a crash can be missing: in two
tests, none and one. When the old computer is back, make it a copy again. What only it had is kept in a folder beside its data:

```sh
./high-availability/postgres-failover.sh rejoin postgres1
```

## Backups

`scripts/backup.sh` works as on one server. Run it where one of each database runs, with a timer, and copy the files to
another place. `scripts/restore.sh` fills only an **empty** cluster, so nothing is overwritten by mistake. To go back to
an earlier state, keep the present one: rename the volumes, or restore on other computers.

## Watch it

`./high-availability/status.sh` shows both copies and ends with 1 when one is missing or more than five minutes behind.
Call it every few minutes from a timer or your monitoring. The Prometheus of OriSOC does not look at these databases.

Updates go as on [one server](UPGRADING.md). For an update of the databases, do one computer at a time, and wait until
`status.sh` shows no gap in between.
