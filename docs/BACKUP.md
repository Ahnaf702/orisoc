# Backup and recovery

## What a backup holds

One zip file with both databases: security events, business events, alerts, notes, rules, log sources with
the hashes of their keys, indicators, users with the hashes of their passwords, and the audit log.

It does not hold:

- the settings file with the secrets, unless you ask for it
- certificates
- logs that wait in the collector's spool

A backup contains everything that your logs contain. Protect it like the server.

## Make a backup

An Ansible installation does it every night at 02:30, and keeps 14 days in `/var/backups/eventscope`.

```sh
sudo eventscope backup                    # now
systemctl list-timers eventscope-backup   # when is the next one?
```

With Compose only: `./scripts/backup.sh FOLDER`, from a cron job. `KEEP_DAYS` sets how long backups are
kept, and `WITH_ENV=1` copies `.env` too.

The platform keeps running. Every backup is complete, so ten backups need ten times the space. With much
data, back up less often, or copy with [clickhouse-backup](https://github.com/Altinity/clickhouse-backup),
which can store differences only.

**Copy the files to another system.** A backup on the same disk does not survive the disk.

## Restore

```sh
sudo eventscope restore /var/backups/eventscope/eventscope-20261225T023000Z.zip
```

The script checks the file, stops the web app and the detector, and replaces all data. The data from
before stays until the restore has worked, so there must be room for both. If something goes wrong, it is
put back. Log lines that arrive during the restore wait on disk and are added afterwards. What arrived
between the backup and the start of the restore is gone.

This was tested with the demo data, with syslog arriving at the same time, and with a damaged file.

## Recover on a new server

1. Install the same version, or a newer one, on the new server.
2. Copy the backup file to it, and restore it as above. The new server has its own secrets, and the restore
   keeps them.
3. Copy your settings from the old `eventscope.env`: OpenCTI, VirusTotal, language model, webhook.
4. Install the certificate.
5. Point the DNS name to the new server. Agents and log sources keep working with their keys.

## Try a restore

A backup that was never restored is a hope. Every three months, on a test machine:

```sh
./scripts/init-env.sh && docker compose up -d --build
./scripts/restore.sh /path/to/backup.zip
./scripts/verify.sh
```

Sign in with your own account, and look for an alert that you remember.

## An interrupted restore

If the machine was turned off during a restore, the earlier data is in `analytics_before_restore` and
`app_before_restore`. To go back to it:

```sh
sudo eventscope up -d clickhouse
sudo eventscope exec clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --multiquery --query "
  DROP DATABASE IF EXISTS analytics SYNC; RENAME DATABASE analytics_before_restore TO analytics;
  DROP DATABASE IF EXISTS app SYNC;       RENAME DATABASE app_before_restore TO app;"'
sudo eventscope up -d
```

Check with `SHOW DATABASES` first which of the two exist, and leave out the lines of the other.
