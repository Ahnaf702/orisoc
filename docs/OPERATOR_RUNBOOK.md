# Operator runbook

For the person who keeps an OriSOC server running. Installation: [step by step](DEPLOY_UBUNTU_24_04.md).

- [How to run the commands](#how-to-run-the-commands)
- [What needs root, and what only reads](#what-needs-root-and-what-only-reads)
- [Every day, week and month](#every-day-week-and-month)
- [Start, stop, reboot](#start-stop-reboot)
- [Change a setting](#change-a-setting)
- [Upgrade](#upgrade)
- [Roll back](#roll-back)
- [Back up](#back-up)
- [Restore](#restore)
- [Recover a lost server](#recover-a-lost-server)
- [Renew the certificate](#renew-the-certificate)
- [When something is wrong](#when-something-is-wrong)

## How to run the commands

Commands with `sudo orisoc` run on the server. Playbooks run in the folder `ansible`:

| Ansible runs | Write |
|---|---|
| On the server | `sudo ./install.sh playbooks/NAME.yml` |
| On another computer | `ansible-playbook -i inventory/production.ini playbooks/NAME.yml -K` |

This page shows the first form. Add `--ask-vault-pass` when you have a `vault.yml`.

## What needs root, and what only reads

All playbooks use sudo on the server, because settings, Docker and the firewall belong to root. **Whoever may use Docker or
run these playbooks has full control of the server.** Do not add analysts to the group `docker`.

| Playbook or command | Root | Only reads | Asks for consent | Interruption |
|---|---|---|---|---|
| `preflight.yml` | yes | yes | | none |
| `configure.yml --check`, `release.yml --check`, `../deploy.yml --check` | yes | yes | | none |
| `rollback.yml` without `confirm` | yes | yes | | none |
| `orisoc ps`, `orisoc logs`, `orisoc restore FILE --check` | yes | yes | | none |
| `verify.yml`, `orisoc verify` | yes | stores 2 test lines | | none |
| `acceptance.yml` | yes | adds a closed test case | | none |
| `acceptance.yml -e recheck=yes` | yes | yes | | none |
| `backup.yml`, `orisoc backup` | yes | adds a file | | none |
| `configure.yml` | yes | no | | seconds, only services whose settings changed |
| `../deploy.yml` | yes | no | | none when nothing differs |
| `upgrade.yml` | yes | no | | about 16 seconds in the test |
| `rollback.yml -e confirm=yes` | yes | no | **yes** | less than a minute |
| `restore.yml -e confirm=yes` | yes | **replaces all data** | **yes** | about half a minute with very little data; hours with much |
| `orisoc down --volumes` | yes | **deletes all data for good** | no | |

## Every day, week and month

| Every | Do | Good is |
|---|---|---|
| Day | Console, **Integrations** and **Log sources** | No silent source, no problem |
| Day | `sudo orisoc verify` | `Everything works.` |
| Day | `df -h /var/lib/docker /var/backups` | Less than 80% used |
| Week | `systemctl status orisoc-backup; ls -lh /var/backups/orisoc` | A file from last night, not much smaller than the one before |
| Week | The copy of the backups on the other system | Is there |
| Month | `sudo apt update && sudo apt full-upgrade`, reboot when asked | |
| Month | [Upgrade](#upgrade) OriSOC. Review the accounts under **Admin**. | |
| Month | The end date of the certificate: `sudo openssl x509 -enddate -noout -in /etc/orisoc/certs/server.crt` | More than 30 days |
| Three months | [Restore](#recover-a-lost-server) a backup on a test server | `acceptance.yml -e recheck=yes` passes there |

**Watch from outside.** A server cannot report that it is down. Let another system request
`https://siem.company.example/` every minute. With `orisoc_monitoring: true`, Prometheus and Grafana also watch disk, spool,
inputs and services, see [monitoring](DEPLOYMENT_GUIDE.md#monitoring). Set `MONITORING_EMAIL_TO` and
the mail server, and Alertmanager tells you, see [problems of the platform](ADMIN_GUIDE.md#problems-of-the-platform-itself).

## Start, stop, reboot

```sh
sudo orisoc ps              # state
sudo orisoc stop            # stop, data stays
sudo orisoc up -d           # start
sudo reboot
```

After a reboot, everything starts by itself. In the test, the console answered after 22 seconds. Wait two minutes before
`orisoc verify`: earlier, it reports services that are still starting.

While OriSOC is stopped, syslog over UDP is lost. Senders over TCP usually wait and send later.

## Change a setting

1. Edit `inventory/group_vars/local.yml`, or `ansible-vault edit` for `vault.yml`.
2. Look at the effect: `sudo ./install.sh playbooks/configure.yml --check --diff`
3. Apply it: `sudo ./install.sh playbooks/configure.yml`

Do not edit `/etc/orisoc/orisoc.env` by hand for settings that are in `local.yml`: the next run replaces them.

**Retention.** `SIEM_RETENTION_DAYS` is the default for new sources, 90 days. Each source can have its own under **Log
sources**. Events older than that are deleted by ClickHouse, and are then only in backups.

## Upgrade

Plan a short interruption of the console. In the test, it was 16 seconds. Syslog over UDP that arrives while the collector
restarts is lost.

1. Read the [changelog](../CHANGELOG.md) and [upgrades](UPGRADING.md).
2. Check that the disk has room for one more backup and 5 GB for images: `df -h`.
3. Get the new version: `cd ~/orisoc && git pull`
4. See what would change: `cd ansible && sudo ./install.sh playbooks/release.yml --check`
5. Upgrade:

   ```sh
   sudo ./install.sh playbooks/upgrade.yml
   ```

It backs up, builds the new version while the old one runs, switches, and checks. **When any step fails, it starts the
earlier version and names the step.** The data stays.

6. Check: `sudo ./install.sh playbooks/acceptance.yml`

Use `upgrade.yml` for a server with data. `deploy.yml` also brings the new version, but without the backup and the way back.

## Roll back

For a version that passed the checks and turns out to be wrong later. The last three releases stay on the server.

```sh
sudo ./install.sh playbooks/rollback.yml                      # shows the plan, changes nothing
sudo ./install.sh playbooks/rollback.yml -e confirm=yes       # goes to the release before this one
sudo ./install.sh playbooks/rollback.yml -e confirm=yes -e release=NAME-FROM-THE-LIST
```

It backs up, switches, and checks. When the older release does not pass, the present one is started again. **The data is not
rolled back**: tables that a newer version added stay, and older versions ignore them. To get old data back, use
[restore](#restore).

Then also bring the folder back to the older commit, or the next run deploys the new version again: `git log --oneline`,
then `git checkout COMMIT`.

## Back up

Every night at 02:30, encrypted, into `/var/backups/orisoc`. 14 files are kept, and **each is a full copy of the data**.
With much data, set `orisoc_backup_keep_days: 3`, and put a disk of its own under `/var/backups`.

```sh
sudo orisoc backup                                                       # now
sudo ./install.sh playbooks/backup.yml -e backup_to=/mnt/safe            # and copy it
```

**Copy these three to another system.** Without them, a lost server is lost:

| What | Where | How often |
|---|---|---|
| The backups | `/var/backups/orisoc/` | Every night |
| The passphrase of the backups | `/etc/orisoc/backup-passphrase` | Once, into a password manager |
| The settings with the keys | `/etc/orisoc/orisoc.env`, `/etc/orisoc/certs/`, `/etc/orisoc/secrets/`, and your `local.yml` and `vault.yml` | After each change, encrypted |

The backup does not hold the settings. Without their `CREDENTIALS_KEY`, stored credentials of integrations have to be
typed again after a restore on another server.

## Restore

> **A restore replaces all data.** What arrived after the backup is gone.

1. Check the file. This changes nothing:

   ```sh
   sudo orisoc restore /var/backups/orisoc/orisoc-DATE.tar.gpg --check
   ```

2. Is there room for the data twice? The present data stays until the restore has worked.
3. Restore:

   ```sh
   sudo ./install.sh playbooks/restore.yml -e backup_file=/var/backups/orisoc/orisoc-DATE.tar.gpg -e confirm=yes
   ```

4. Check: `sudo ./install.sh playbooks/acceptance.yml -e recheck=yes`. It looks for the last test case.

A damaged file or a wrong passphrase stops the restore, and the present data stays. **Accounts and passwords are part of the
data**: sign in with the ones from the day of the backup.

## Recover a lost server

Also use this to test your backups, on a second virtual machine.

1. Create a virtual machine and install the same version of OriSOC, or a newer one, as in the [guide](DEPLOY_UBUNTU_24_04.md).
   Use the same `local.yml`. For a test, keep it in a network that your log senders do not reach.
2. Copy the old passphrase to the new server, readable for root only: `/root/old-passphrase`.
3. Restore. With Ansible on another computer, `upload=true` copies the file first:

   ```sh
   ansible-playbook -i inventory/production.ini playbooks/restore.yml -K -e confirm=yes -e upload=true \
     -e backup_file=/mnt/safe/orisoc-DATE.tar.gpg -e passphrase_file=/root/old-passphrase
   ```

   With the file already on the new server, leave out `upload=true`.
4. `playbooks/acceptance.yml -e recheck=yes` finds the test case of the old server. It signs in with the password of the
   old server, so put that one into `vault.yml`.
5. Set `CREDENTIALS_KEY` in `/etc/orisoc/orisoc.env` to the value of the old server, then `sudo orisoc up -d`. Or type the
   credentials of the integrations again.
6. Move the DNS name, or the address, to the new server. Remove `/root/old-passphrase`.

How long this takes with your data, only a test on your hardware can tell. Write it down: it is your real recovery time.

## Renew the certificate

1. Put the new files where `orisoc_tls_cert` and `orisoc_tls_key` point to.
2. `sudo ./install.sh playbooks/preflight.yml` checks that key, name and date fit.
3. `sudo ./install.sh playbooks/configure.yml` installs them. The services that read them restart.

## Nobody can sign in

When the identity provider fails, use an emergency account. Without one, on the server:

```sh
sudo orisoc exec backend python -m app.cli.sign_in passwords      # everybody may use passwords again
```

It is in the audit log. Set the rule again when the provider is back.

## When something is wrong

Start here, in this order:

```sh
sudo orisoc verify                          # which part fails?
sudo orisoc ps                              # is a service restarting?
sudo orisoc logs --since 15m SERVICE        # what does it say?
df -h /var/lib/docker; free -h              # disk or memory full?
timedatectl                                 # is the clock right?
```

| Problem | First steps |
|---|---|
| Console does not open | `backend` and `frontend` in `orisoc ps`. Then the network: `curl -vk https://127.0.0.1` on the server. |
| No new logs | `sudo ss -lunp \| grep 514`, `sudo iptables -S ORISOC`: is the sender's network in the list? **Log sources**, Unknown senders. |
| Logs, but no alerts | `sudo orisoc logs --since 15m detector` |
| Disk full | Shorten the retention of the largest sources, delete old backups that you have elsewhere. **Never delete files in `/var/lib/docker`.** |
| A service restarts again and again | `sudo dmesg \| grep -i oom`. Out of memory: add memory, or raise `CLICKHOUSE_MEMORY`. |
| Upgrade failed | The earlier version runs. The message names the step. Report it with `sudo orisoc logs --since 30m`. |
| Forgotten administrator password | Another administrator sets a new one under **Admin** |
| You suspect that somebody entered the server | Take a snapshot first. Do not clean up. Change all secrets on a new server, and [restore](#recover-a-lost-server) there. |

More: [Troubleshooting](TROUBLESHOOTING.md), [guide for administrators](ADMIN_GUIDE.md), [backup and recovery](BACKUP_RESTORE.md).
