# Upgrades

## With Ansible

```sh
cd ~/vigitara && git pull
cd ansible && ansible-playbook -i inventory/hosts.ini playbooks/upgrade.yml
```

`sudo ./install.sh` does the same without the backup and the rollback. Details are in
[Upgrade and rollback](ANSIBLE_DEPLOYMENT.md#upgrade-and-rollback). Syslog that arrives by UDP while the collector restarts
is lost; TCP senders reconnect.

## With Compose only

```sh
./scripts/backup.sh
git pull
./scripts/init-env.sh --update          # adds settings that are new
docker compose up -d --build --wait
./scripts/verify.sh
```

## From 0.2 (Eventscope) to 0.3 (Vigitara)

With the new name, the project, its volumes and its folders have new names too, so 0.3 does not find the
data of 0.2 by itself. Move it with a backup:

1. On the old version: `sudo eventscope backup`, or `./scripts/backup.sh`. Copy the zip file away.
2. Stop the old version: `sudo eventscope down`, or `docker compose down`, **without** `--volumes`.
   Its data stays as a second safety net.
3. Install 0.3 next to it, with [Ansible](ANSIBLE_DEPLOYMENT.md#fresh-installation) or Compose.
4. Restore the zip file: `sudo vigitara restore eventscope-....zip`. The migrations then add what is new.
5. Copy your own settings, for OpenCTI, VirusTotal or a language model.
6. When everything is there, remove the old volumes and `/opt/eventscope`.

| Change | What to do |
|---|---|
| PostgreSQL is a second database | Nothing. It is created. Plan 1 GB more memory. |
| New ports 2055, 6343 and 162, all UDP | Only if other programs use them |
| `ansible/vars.yml` and `inventory.ini` are gone | Put your values into `inventory/group_vars/local.yml`, and the server into `inventory/hosts.ini`. The names start with `vigitara_`. |
| The intake header `X-Eventscope-Key` is now `X-Vigitara-Key` | Change agents that use it. `Authorization: Bearer` stays the same, and so do the keys. |
| 119 rules instead of 16 | Rules that you changed stay as they are. Look at the number of alerts for some days. |
| Backups are `.tar` files, and encrypted with Ansible | Keep the [passphrase](BACKUP_RESTORE.md#the-passphrase). Old zip files can still be restored. |

This way was tested with a backup of 0.2 with its demo data: all events, users and passwords were there.

## From 0.1

Go to 0.2 first, or restore a backup of 0.1 in 0.3 the same way. Only the way through 0.2 was tested.

## Versions of the databases

`clickhouse/clickhouse-server:26.8` is a long-term support version. `docker compose pull clickhouse`
gets its latest patch. Do not skip more than one long-term version, and read ClickHouse's notes
before you change it. A new major version of PostgreSQL needs a backup and restore.
