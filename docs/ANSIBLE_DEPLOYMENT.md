# Installation with Ansible

The reference. For a first installation, follow the [step by step guide](DEPLOY_UBUNTU_24_04.md).

- [What you need](#what-you-need)
- [Fresh installation](#fresh-installation)
- [All commands](#all-commands)
- [What it does](#what-it-does)
- [Settings and secrets](#settings-and-secrets)
- [HTTPS](#https)
- [Firewall](#firewall)
- [Upgrade and rollback](#upgrade-and-rollback)
- [Behind a company proxy](#behind-a-company-proxy)
- [Remove it](#remove-it)
- [What was tested](#what-was-tested)

## What you need

| | |
|---|---|
| Server | Ubuntu Server 22.04 LTS or 24.04 LTS, freshly installed. x86_64; arm64 should work and is not tested. |
| Smallest size | 2 CPU cores, 4 GB of memory, 20 GB of free disk. The playbook checks memory and disk. |
| Recommended | 4 cores, 16 GB, SSD. See [size of the server](DEPLOYMENT_GUIDE.md#size-of-the-server). |
| Access | A user with `sudo`, and the internet for Ubuntu, Docker Hub, PyPI and npm |
| Ansible | `ansible-core` 2.17 or newer, on the server itself or on your computer |

## Fresh installation

**On the server itself.** The script installs Ansible into a folder of its own, because the version in
Ubuntu 22.04 is too old, and then runs `deploy.yml`: the read-only [preflight](DEPLOY_UBUNTU_24_04.md#preflight-messages), and the installation.

```sh
git clone https://github.com/Ahnaf702/orisoc.git ~/orisoc
cd ~/orisoc/ansible
cp inventory/group_vars/local.yml.example inventory/group_vars/local.yml
nano inventory/group_vars/local.yml
sudo ./install.sh
```

Put at least this into `local.yml`. Git ignores the file.

```yaml
orisoc_domain: siem.company.example
orisoc_admin_email: you@company.example
orisoc_syslog_networks: [10.0.0.0/8]
```

**From your computer**, for one or more servers. Name them in a file of your own, such as
`inventory/production.ini`, which Git ignores. Use that name instead of `hosts.ini` in the commands below.

```ini
[orisoc]
siem.company.example ansible_user=ubuntu
```

```sh
cd ansible
pip install -r requirements.txt
ansible-playbook -i inventory/production.ini deploy.yml --ask-become-pass
```

The run ends with checks that send two log lines and look for them in the database. Then read the
password, sign in at `https://siem.company.example`, change it, and delete the file:

```sh
sudo cat /etc/orisoc/admin-password
```

## All commands

Run them in the folder `ansible`. Add `--ask-become-pass` when sudo asks for a password, and
`--ask-vault-pass` when you use a vault.

| Task | Command | Interruption |
|---|---|---|
| Fresh installation, or the same again | `ansible-playbook -i inventory/hosts.ini deploy.yml` | |
| Check a server before the installation | `ansible-playbook -i inventory/hosts.ini playbooks/preflight.yml` | None, only reads |
| Change settings, certificate or firewall | `ansible-playbook -i inventory/hosts.ini playbooks/configure.yml` | Only services whose settings changed restart, some seconds |
| Bring this version to the server | `ansible-playbook -i inventory/hosts.ini playbooks/release.yml` | Less than a minute when something changed |
| See what would change | `ansible-playbook -i inventory/hosts.ini playbooks/release.yml --check` | None |
| Check the installation | `ansible-playbook -i inventory/hosts.ini playbooks/verify.yml` | None |
| Follow a test event to an alert and a case | `ansible-playbook -i inventory/hosts.ini playbooks/acceptance.yml` | None |
| Upgrade, with backup and rollback | `ansible-playbook -i inventory/hosts.ini playbooks/upgrade.yml` | Less than a minute |
| Go back to an earlier release | `ansible-playbook -i inventory/hosts.ini playbooks/rollback.yml -e confirm=yes` | Less than a minute |
| Back up now | `ansible-playbook -i inventory/hosts.ini playbooks/backup.yml -e backup_to=/mnt/safe` | None |
| Restore | `ansible-playbook -i inventory/hosts.ini playbooks/restore.yml -e backup_file=FILE -e confirm=yes` | While it restores. Syslog waits on disk. |
| Move an installation of 0.3 (Vigitara) | `ansible-playbook -i inventory/hosts.ini playbooks/migrate-from-vigitara.yml -e confirm=yes` | [Some minutes](UPGRADING.md#from-03-vigitara) |
| Install collectors on other servers | `ansible-playbook -i inventory/hosts.ini playbooks/collectors.yml` | |
| Let Ubuntu servers send their logs | `ansible-playbook -i inventory/hosts.ini playbooks/forward-logs.yml -e forwarder_server=siem.company.example` | |

Every playbook can run again. When nothing differs, nothing changes and no service restarts.

**On the server**, the command `orisoc` runs Docker Compose with the right files:

```sh
sudo orisoc ps                      # state of the services
sudo orisoc logs -f collector       # follow a log
sudo orisoc restart backend
sudo orisoc verify                  # check everything from end to end
sudo orisoc backup
sudo orisoc restore FILE
```

## What it does

| Role | Does |
|---|---|
| `preflight` | Checks system, size, clock, ports, name, certificate and downloads. Changes nothing. |
| `common` | Checks the Ubuntu version, memory and disk. Creates the service account `orisoc` (10001), and the folders with tight permissions. Raises the network buffers, so that bursts of UDP are not lost. |
| `docker` | Installs Docker Engine and the Compose plugin from the Ubuntu archive, unless a working Docker is there. Limits the size of container logs. |
| `aisoc` | Writes `/etc/orisoc/orisoc.env` with random secrets that never leave the server. Copies the release to `/opt/orisoc/releases/`, builds the images, starts the services, creates the first administrator, and installs the systemd unit. |
| `database` | Waits for both databases, and runs the migrations |
| `tls` | Creates a self-signed certificate, or installs yours, for the web app and syslog |
| `firewall` | Limits who can reach which port |
| `monitoring` | Starts Prometheus and Grafana when you turn them on |
| `backup` | Creates the passphrase and a systemd timer for the nightly backup |
| `collector`, `forwarder` | For other servers |

| Folder on the server | Holds |
|---|---|
| `/etc/orisoc` | Settings, certificates, secrets of inputs, plugins, backup passphrase |
| `/opt/orisoc` | The last three releases. `current` points to the one that runs. |
| `/var/backups/orisoc` | Backups |
| `/var/lib/docker/volumes` | The databases |

## Settings and secrets

| File in `inventory/group_vars` | For |
|---|---|
| `all.yml` | Examples and the settings that most people change |
| `local.yml` | Your values. Git ignores it, so your copy stays clean for upgrades. |
| `vault.yml` | Your secrets, encrypted. Git ignores it too. |

```sh
cd inventory/group_vars
cp vault.yml.example vault.yml
nano vault.yml
ansible-vault encrypt vault.yml
```

The passwords of the databases are not in any of these files. They are created on the server.

The most useful settings. All of them, with comments, are in `roles/settings/defaults/main.yml`.

| Setting | Default | Meaning |
|---|---|---|
| `orisoc_profile` | `poc` | `production` makes the preflight [stricter](PRODUCTION_READINESS.md#the-stricter-check) |
| `orisoc_offline` | false | The images are on the server, so downloads are not checked |
| `orisoc_domain` | the server's name | Name in the certificate and in links |
| `orisoc_admin_email` | empty | First administrator. Empty creates none. |
| `orisoc_tls_cert`, `orisoc_tls_key` | empty | Files of your certificate, on the machine with Ansible. A relative path begins in `ansible/`. |
| `orisoc_syslog_networks` | private networks | Who may send syslog, flows and traps. `[]` allows everybody. |
| `orisoc_web_networks` | `[]` | Who may open the web app. `[]` allows everybody. |
| `orisoc_collector_networks` | `[]` | Servers with a [collector of their own](DEPLOYMENT_GUIDE.md#remote-collectors-with-ansible) |
| `orisoc_monitoring` | false | Prometheus and Grafana |
| `orisoc_backup_time`, `orisoc_backup_keep_days` | 02:30, 14 | Nightly backup |
| `orisoc_backup_encrypt` | true | Encrypt backups with the passphrase on the server |
| `orisoc_demo` | false | Synthetic data and public demo accounts, for a trial only |
| `orisoc_settings` | `{}` | Any setting from [Configuration](CONFIGURATION.md) |
| `orisoc_secret_settings` | `{}` | The same for secrets, in `vault.yml` |
| `orisoc_compose_files` | `[]` | For example `docker-compose.cold-s3.yml` |

## HTTPS

With a certificate from your own CA or a public one, set both files and run `configure.yml`. The first
file has to hold the whole chain.

```yaml
orisoc_tls_cert: files/siem.crt
orisoc_tls_key: files/siem.key
```

For Let's Encrypt, get the certificate with a DNS challenge on the machine that runs Ansible, point both
settings to `fullchain.pem` and `privkey.pem`, and run `configure.yml` after each renewal. This path is
described, not tested.

Syslog over TLS uses the same certificate.

## Firewall

Docker opens published ports before UFW sees the traffic, so `ufw deny 514` has no effect on them. The
playbook therefore writes its rules into Docker's own chain `DOCKER-USER`, and a systemd unit restores
them at boot. Look at them with `sudo iptables -S ORISOC`. The ports are listed in the
[deployment guide](DEPLOYMENT_GUIDE.md#ports).

UFW still protects SSH and everything else on the server. The playbook does not change it.

Outgoing connections go only to what you configure: OpenCTI, VirusTotal, a language model, webhooks,
inputs. The databases have no route to the internet, unless you turn on cold storage on S3.

## Upgrade and rollback

```sh
cd ~/orisoc && git pull
cd ansible && ansible-playbook -i inventory/hosts.ini playbooks/upgrade.yml
```

The playbook makes a backup, adds new settings, builds the new images while the old version runs, switches,
and runs the checks. **If anything fails, it starts the earlier version again and says why.** Migrations
only add tables and columns, so the earlier version works with the newer database.

To go back later, see [the runbook](OPERATOR_RUNBOOK.md#roll-back):

```sh
ansible-playbook -i inventory/hosts.ini playbooks/rollback.yml                    # shows the plan
ansible-playbook -i inventory/hosts.ini playbooks/rollback.yml -e confirm=yes
```

## Behind a company proxy

Docker needs the proxy to download images ([Docker's documentation](https://docs.docker.com/engine/daemon/proxy/)),
and the image build needs it for packages:

```yaml
orisoc_build_args:
  - --build-arg
  - HTTPS_PROXY=http://proxy.company.example:3128
```

If the proxy replaces certificates, also pass `PYTHON_IMAGE`, `NODE_IMAGE` and `NGINX_IMAGE` with base images that
trust your CA.

## Remove it

```sh
sudo systemctl disable --now orisoc orisoc-firewall orisoc-backup.timer
sudo orisoc down --volumes                    # deletes all data for good
sudo rm -r /opt/orisoc /etc/orisoc /usr/local/bin/orisoc /etc/sysctl.d/60-orisoc.conf
sudo rm /etc/systemd/system/orisoc*
```

Copy `/etc/orisoc/backup-passphrase` first if you want to keep the backups in `/var/backups/orisoc`.

## What was tested

The present playbooks: see the [test report of the deployment](DEPLOYMENT_TEST_REPORT.md). Earlier ones:

On 26 December 2026, with version 0.4.0, inside privileged system containers with systemd:

| Tested | On | Result |
|---|---|---|
| Fresh installation with `install.sh` | 24.04 | Works, all checks pass |
| Second run without changes | 24.04 | 0 changes, no restart |
| Upgrade with a backup | 24.04 | Works |
| Upgrade with a version that is broken on purpose | 24.04 | The earlier version ran again by itself |
| Move from Vigitara 0.3 with its data, settings, keys and a changed rule | 22.04 | Works |
| Backup, and a restart of the server | 22.04 | Works |

On 25 December 2026, with version 0.3.0, on 22.04 and 24.04, and not repeated since on 22.04: `deploy.yml` (now `release.yml`) and `configure.yml` with
`--check`, one changed setting, download and restore of a backup with the playbooks, firewall rules, the nightly timer, and
`collectors.yml` over SSH.

Not tested: physical or virtual machines, arm64, certificates from a public CA, and a server with
other software on it.
