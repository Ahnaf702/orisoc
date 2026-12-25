# Upgrades

## With Ansible

Get the new code, and run the same command as for the installation:

```sh
cd ~/eventscope && git pull
sudo eventscope backup
cd ansible && sudo ./install.sh
```

New settings are added to `/etc/eventscope/eventscope.env`, and yours stay. The new images are built
while the old version runs. Then the services restart, which takes less than a minute. Syslog that
arrives by UDP during the restart of the collector is lost; TCP senders reconnect.

## With Compose only

```sh
./scripts/backup.sh
git pull
./scripts/init-env.sh --update          # adds settings that are new
docker compose up -d --build
./scripts/verify.sh
```

## From 0.1.0 to 0.2.0

| Change | What to do |
|---|---|
| New secret `CLICKHOUSE_INGEST_PASSWORD` | `./scripts/init-env.sh --update`. Without it, Compose stops with "Missing in .env". |
| New ports 5514 and 6514 on 127.0.0.1 | Set `SYSLOG_PORT` and `SYSLOG_TLS_PORT` if they are in use |
| Two more services and more memory | Plan 2 GB more |
| The start page is the security overview | The dashboard is under Analytics |
| `frontend/nginx.conf` was split | Move your own changes to `frontend/app.conf` |
| New permissions | Analysts can also read logs and alerts. Check who has this role. |

Migrations 0006 and 0007 only add tables. Events, dashboards, users and saved views stay. This upgrade was
run with the sample data of 0.1.0: all 117,807 events, the users and their passwords were the same after
it.

If you installed 0.1.0 with Compose and want to move to the Ansible installation, make a backup, install
with Ansible, and run `sudo eventscope restore FILE`.

## Go back

Migrations are not undone. To return to the version before, restore the backup that you made with it:

```sh
sudo ls -t /opt/eventscope/releases                       # the last three releases
sudo ln -sfn /opt/eventscope/releases/OLD /opt/eventscope/current
sudo eventscope restore /var/backups/eventscope/FILE.zip
```

This also replaces everything that arrived since the backup. This path was not tested.

## Versions of ClickHouse

The image `clickhouse/clickhouse-server:26.8` is a long-term support version. `docker compose pull
clickhouse` gets its latest patch. Do not skip more than one long-term version, and read ClickHouse's
notes before you change it.
