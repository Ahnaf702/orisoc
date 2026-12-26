# Backup and recovery

## What a backup holds

One file with everything from both databases, for all tenants: events, alerts, cases, assets, rules, log
sources with the hashes of their keys, encrypted credentials, attack chains, conversations with the assistant, indicators, response actions with their audit chain, users with
the hashes of their passwords, and the audit log.

It does not hold:

- the settings file with the secrets, unless you ask for it. **Without its `CREDENTIALS_KEY`, the stored credentials of
  inputs and language models cannot be opened after a restore on another server, and have to be typed again.**
- certificates, files in `secrets/`, plugins, and language models in `models/`
- logs that wait in a collector's spool
- the figures of Prometheus

| File name ends with | Meaning |
|---|---|
| `.tar.gpg` | Encrypted with GnuPG (AES-256). The default with Ansible. |
| `.tar` | Not encrypted. It contains everything that your logs contain, so protect it like the server. |
| `.zip` | From version 0.2 |

Checksums inside the file and next to it show damage.

## Make a backup

An Ansible installation does it every night at 02:30, and keeps 14 days in `/var/backups/orisoc`.

```sh
sudo orisoc backup                    # now
systemctl list-timers orisoc-backup   # when is the next one?
ansible-playbook -i inventory/hosts.ini playbooks/backup.yml -e backup_to=/mnt/safe   # and copy it here
```

With Compose only: `./scripts/backup.sh FOLDER`, from a cron job. `BACKUP_PASSPHRASE_FILE` encrypts,
`KEEP_DAYS` sets how long backups are kept, and `WITH_ENV=1` adds `.env` to an encrypted one.

The platform keeps running. Every backup is complete, so ten backups need ten times the space, and data on
cold storage is copied too. With terabytes, use
[clickhouse-backup](https://github.com/Altinity/clickhouse-backup), which can store differences only.

**Copy the files to another system.** A backup on the same disk does not survive the disk.

## The passphrase

Ansible creates it in `/etc/orisoc/backup-passphrase`. **Without it, nobody can open a backup, and it
is not part of any backup.** Copy it into your password manager today:

```sh
sudo cat /etc/orisoc/backup-passphrase
```

## Restore

Test the file first. This changes nothing:

```sh
sudo orisoc restore /var/backups/orisoc/orisoc-20261225T023000Z.tar.gpg --check
```

Then restore it:

```sh
sudo orisoc restore /var/backups/orisoc/orisoc-20261225T023000Z.tar.gpg
```

The script stops the web app, the detector and the inputs, and replaces all data. The data from before
stays until the restore has worked, so there must be room for both. If something goes wrong, it is put
back. Log lines that arrive during the restore wait on disk and are added afterwards. What arrived between
the backup and the start of the restore is gone.

## Recover on a new server

1. Install the same version, or a newer one, on the new server.
2. Restore the file from the other system, with the passphrase of the old server:

   ```sh
   ansible-playbook -i inventory/hosts.ini playbooks/restore.yml -e upload=true \
     -e backup_file=/mnt/safe/orisoc-....tar.gpg -e passphrase_file=/root/old-passphrase -e confirm=yes
   ```

   The new server has its own database passwords, and the restore keeps them.
3. Copy your settings, certificates, the files in `secrets/` and your plugins. Copy the value of `CREDENTIALS_KEY` from
   the old settings file into the new one, and run `sudo orisoc up -d`.
4. Point the DNS name to the new server. Agents and log sources keep working with their keys.

## Try a restore

A backup that was never restored is a hope. Every three months, on a test machine:

```sh
./scripts/init-env.sh && docker compose up -d --build --wait
BACKUP_PASSPHRASE_FILE=./passphrase ./scripts/restore.sh /path/to/backup.tar.gpg
./scripts/verify.sh
```

Sign in with your own account, and look for an alert that you remember.

## What was tested

With the demo data on one machine: backup and restore of two tenants, with and without encryption,
while logs arrived; a wrong passphrase, a changed file, a file from version 0.2, and data on cold
storage. Not tested: hundreds of gigabytes, and how long that takes.

## An interrupted restore

If the machine was turned off during a restore, the earlier data is still there, in databases whose names
end with `_before_restore`. Look at them:

```sh
sudo orisoc up -d clickhouse postgres
sudo orisoc exec clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "SHOW DATABASES"'
sudo orisoc exec postgres sh -c 'psql -U "$POSTGRES_USER" -d postgres -c "SELECT datname FROM pg_database"'
```

For each of them, drop the incomplete database, and give the earlier one its name back. For the first
tenant and PostgreSQL:

```sh
sudo orisoc exec clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --multiquery --query "
  DROP DATABASE IF EXISTS analytics SYNC; RENAME DATABASE analytics_before_restore TO analytics;
  DROP DATABASE IF EXISTS app SYNC;       RENAME DATABASE app_before_restore TO app;"'
sudo orisoc exec postgres sh -c 'psql -U "$POSTGRES_USER" -d postgres \
  -c "DROP DATABASE IF EXISTS orisoc" -c "ALTER DATABASE orisoc_before_restore RENAME TO orisoc"'
sudo orisoc run --rm migrate
sudo orisoc up -d
```

Leave out every line whose `_before_restore` database does not exist: it was not replaced yet. Then you
can start the restore again.
