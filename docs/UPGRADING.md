# Upgrades

## With Ansible

```sh
cd ~/orisoc && git pull
cd ansible && ansible-playbook -i inventory/hosts.ini playbooks/upgrade.yml
```

`sudo ./install.sh` does the same without the backup and the rollback. Details are in
[Upgrade and rollback](ANSIBLE_DEPLOYMENT.md#upgrade-and-rollback). Syslog that arrives by UDP while the collector restarts
is lost; TCP senders reconnect. The [runbook](OPERATOR_RUNBOOK.md#upgrade) shows each step.

## With Compose only

```sh
./scripts/backup.sh
git pull
./scripts/init-env.sh --update          # adds settings that are new
docker compose up -d --build --wait
./scripts/verify.sh
```

## From 0.3 (Vigitara)

The product has a new name, and so have its containers, volumes, folders and commands. OriSOC therefore does not find
the data of 0.3 by itself. Move it once.

**With Ansible**, on the same server. The playbook backs up, stops the old version, installs the new one with the same
settings, passwords and certificates, restores, and checks:

```sh
cd ~/orisoc/ansible
ansible-playbook -i inventory/hosts.ini playbooks/migrate-from-vigitara.yml -e confirm=yes
```

If you installed 0.3 with `install.sh` on the server itself, unpack OriSOC next to it, copy your `local.yml` into
`ansible/inventory/group_vars/`, and run `sudo ./install.sh playbooks/migrate-from-vigitara.yml -e confirm=yes`.

**With Compose only:**

1. In the old folder: `./scripts/backup.sh /mnt/backup`, then `docker compose down`, **without** `--volumes`.
2. Unpack OriSOC into another folder, and run `./scripts/init-env.sh`.
3. Copy your own settings from the old `.env`, such as `PUBLIC_URL`, ports, certificates, OpenCTI and the language model.
   Do not copy the names of databases and accounts. Copy `certs/` and `secrets/`.
4. `docker compose up -d --build --wait`, then `./scripts/restore.sh /mnt/backup/vigitara-....tar.gpg --yes`.
   For an encrypted backup, set `BACKUP_PASSPHRASE_FILE`.
5. `./scripts/verify.sh`

**To go back**, stop OriSOC and start the old version. Its volumes were not changed. Remove them when you are sure:
`docker volume ls | grep vigitara`.

| Change | What to do |
|---|---|
| New names: `orisoc`, `/etc/orisoc`, `/opt/orisoc`, `orisoc_*` in Ansible | Change your own scripts and monitoring. Variables that begin with `vigitara_` still work in the inventory. |
| Metrics begin with `orisoc_` | Change your own dashboards and alarms |
| Keys of log sources | Nothing. Old keys (`vgt_`) and the header `X-Vigitara-Key` still work. |
| Signed webhooks for response actions | Both headers are sent, `X-OriSOC-Signature` and the old one. The old one ends with version 0.6. |
| Codes of rules begin with `ORI-` instead of `VGT-` | Nothing. The rules keep their changes and alerts. |
| 315 rules instead of 119 | Rules that you changed or turned off stay as they are. Look at the number of alerts for some days. |
| `CREDENTIALS_KEY` is a new secret | It is created. Copy it into your password manager. |
| Permissions `ai:manage` and others | Administrators have them. Add them to your own roles where needed. |
| Hosted language models | They get nothing beyond what `.env` allowed until now. Look at AI settings, Policy. |

## From 0.2 (Eventscope)

The same way as [with Compose](#from-03-vigitara): back up with the old version, install OriSOC next to it, and restore
the zip file with `sudo orisoc restore eventscope-....zip`. The migrations add what is new. PostgreSQL is a second
database since 0.3, so plan 1 GB more memory.

## From 0.1

Go to 0.2 first, or restore a backup of 0.1 the same way. Only the way through 0.2 was tested.

## Versions of the databases

`clickhouse/clickhouse-server:26.8` is a long-term support version. `docker compose pull clickhouse`
gets its latest patch. Do not skip more than one long-term version, and read ClickHouse's notes
before you change it. A new major version of PostgreSQL needs a backup and restore.
