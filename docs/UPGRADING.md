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

## From 0.6

The way above is all. The databases only get new tables and columns, and a second run changes nothing. Keep a backup anyway.

| Change | What to do |
|---|---|
| **Boards** | Each one is there again as a copy of its author, which only the author sees. Share it again. The old ones stay under **Search boards of 0.6**. |
| The look | Tell people where to change it: **Light theme** or **Dark theme** at the bottom of the menu. Browsers that used 0.6 stay dark. |
| Your own roles | New rights for compliance, audits, reports, boards and MCP. Own roles do not get them. Look at the [templates](ADMIN_GUIDE.md#roles). |
| `restricted:read` | Nobody has it, also not administrators. Give it to those who may read referrals about people. |
| Controls | **Compliance → Controls → Measure by itself** begins the measuring. It opens findings, so name an owner first. |
| The seal of the audit log | On. Set up the [independent copy](AUDITOR_GUIDE.md#an-independent-copy-of-the-audit-log). |
| Programs that use the API | Nothing breaks. New fields and paths are in the [list](api/COMPATIBILITY.md). |
| Your own checks of containers | `python -m app.siem.detector --check` still works. The new `python -m app.alive detector` is faster. |

### Back to 0.6

Version 0.6 starts with the databases of 0.7 and passes over the new tables. Only playbooks need work, because 0.6 refuses words that it does not know, and then starts none at all. So prepare it **while 0.7 still runs**:

```sh
./scripts/backup.sh
docker compose exec backend python -m app.cli.prepare_rollback          # shows what would change
docker compose exec -T backend python -m app.cli.prepare_rollback --yes > before-rollback.json
```

| | In 0.6 afterwards |
|---|---|
| Playbooks without anything new | Stay in use |
| Playbooks with new steps or new starts | Out of use. They are in `before-rollback.json`. |
| Their runs | Stopped. Actions that wait for a decision stay under Response. |
| Obligations, controls, findings, audits, reports, boards, seals | Stay for the next upgrade. **Nobody measures, reminds or seals in between.** A deadline that passes in that time is noticed afterwards. |

Then start the old release with the same `.env`. With Ansible, `playbooks/rollback.yml` does all of this.

## From 0.5

The way above is all. The databases only get new tables and columns, and a second run changes nothing. Keep a backup anyway.

| Change | What to do |
|---|---|
| **Hosted language models** | They get nothing until somebody [approves](AI_INTEGRATION_GUIDE.md#approve-a-hosted-model) each one. The fixed rules answer until then. A model in `.env` counts as approved by whoever wrote that file. |
| `DATA_TOKEN_KEY` | `init-env.sh --update` makes it. Keep a copy. Remote collectors need the same value, see the [banking guide](BANKING_GUIDE.md#what-is-stored-and-what-is-not). |
| 22 rules for payments | On, and silent without payment events |
| Your own roles | New right `audit:evidence` under **Admin → Roles**. The role `auditor` is new. |
| Everything else | Off, or without effect, until you set it |

### Back to 0.5

First go [back to 0.6](#back-to-06). The `prepare_rollback` of 0.6 then prepares the way to 0.5.

Version 0.5 starts with the databases of 0.6 and passes over what it does not know. Some of that protected something, so prepare it **while 0.6 still runs**:

```sh
./scripts/backup.sh
docker compose exec backend python -m app.cli.prepare_rollback          # shows what would change
docker compose exec -T backend python -m app.cli.prepare_rollback --yes > before-rollback.json
```

| | In 0.5 afterwards |
|---|---|
| Rules with expressions, lists or fields of a source | Removed. 0.5 would read them in another way, or stop. |
| Hosted language models | Turned off. 0.5 knows no approvals. |
| People with limits, and auditors | Their accounts are turned off. 0.5 would show them everything. |
| Cases in a compartment | Nobody sees them. The database hides them. |
| Exports | Need no second person any more |
| People who sign in with a directory, SAML or a passkey | Cannot sign in. Keep an emergency account with a password. |
| Holds, lists, playbooks, tests of controls | Stay for the next upgrade. Playbooks stand still. |

Then start the old release with the same `.env`. With Ansible, `playbooks/rollback.yml` does all of this, and writes the record to
`/var/backups/orisoc`. A failed `upgrade.yml` does it too. After the next upgrade, turn accounts and models on again: `before-rollback.json` names them. Removed rules of the
library come back by themselves, and your own ones are in that file.

**This step is not optional.** Without it, rules that 0.5 cannot read stop the detection of the whole tenant.

### Without the internet

On a computer with the internet, from a clean checkout of the release:

```sh
python3 scripts/release_package.py new-key release.key                  # once. Keep it offline.
python3 scripts/release_package.py build --key release.key --images     # dist/orisoc-0.6.0.zip
```

On the server, with the public key that you got on another way:

```sh
python3 verify_evidence.py orisoc-0.6.0.zip --key PUBLIC_KEY && unzip orisoc-0.6.0.zip
tar xf source.tar && docker load -i images.tar
```

The package holds the source, a bill of materials (CycloneDX), how it was made, and the images. Every file is in one signed list.

## From 0.4

The way above is all. The databases only get new tables and columns, and a second run changes nothing. Plan 100 MB more
memory with monitoring, for Alertmanager.

| Change | What to do |
|---|---|
| Second factor, single sign-on, end of idle sessions | Nothing. They are off until you [set them](ADMIN_GUIDE.md#sign-in). |
| Mail, test event, lists of vulnerabilities, addresses for the monitoring | Off until you set them in `.env`. With Ansible: `orisoc_settings`. |
| Hosted language models | They no longer get free text, such as messages and command lines. Answers can be shorter. **AI settings → Policy** allows it again. |
| Approved cases for the assistant | Older conversations are checked again against your present rights |
| Round brackets in searches | `( a OR b )` with spaces is now an alternative. A bracket as text needs quotes. |
| UDP port 5163 | New, for the input for SNMP version 3 traps. Nothing answers there without one. |
| Your own roles | Look at the new permissions under **Admin → Roles** |

**Back to 0.4.** Version 0.4 starts with the databases of 0.5 and ignores what it does not know. It would not
understand rules with brackets, and **it does not ask for a second factor or use single sign-on**. So:

```sh
./scripts/backup.sh
docker compose exec backend python -m app.cli.prepare_rollback          # shows what would change
docker compose exec backend python -m app.cli.prepare_rollback --yes    # turns off those rules, makes urgent ones ordinary
```

Then start the old release with the same `.env`. With Ansible, `playbooks/rollback.yml` does all of this, and writes the record to
`/var/backups/orisoc`. A failed `upgrade.yml` does it too. Close the web app to other networks first
if you relied on the second factor. New documents, messages and controls stay in the database for the next upgrade.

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
