# Installation

## Supported systems

| | |
|---|---|
| Operating system | Ubuntu Server 22.04 LTS and 24.04 LTS, on x86_64 or arm64 |
| Docker | From Ubuntu (`docker.io`, `docker-compose-v2`), or an existing Docker with Compose 2.20 or newer |
| Browser | A current Chrome, Edge, Firefox or Safari |

The installation was run on both Ubuntu versions on x86_64, in system containers. It was not run on
arm64 or on physical servers. See [What was tested](#what-was-tested).

## Size of the server

| Events per second, average | CPU cores | Memory | Disk for 90 days |
|---|---|---|---|
| up to 100 | 4 | 8 GB | 120 GB |
| up to 500 | 4 | 16 GB | 600 GB |
| up to 2,000 | 8 | 32 GB | 2.4 TB |

These are estimates, not measurements. They assume 150 bytes per event on disk, about twice what the
[benchmark](BENCHMARK.md) needed for its regular data. Your log lines decide the real figure, so read it
after some days:

```sh
sudo vigitara exec clickhouse sh -c 'clickhouse-client --password "$CLICKHOUSE_PASSWORD" --user "$CLICKHOUSE_USER" \
  --query "SELECT formatReadableSize(sum(bytes_on_disk)), sum(rows) FROM system.parts WHERE active AND database = '\''analytics'\''"'
```

One server does everything. There is no cluster mode, so plan for backups rather than for failover.
Set `CLICKHOUSE_MEMORY` to about half of the server's memory.

## Install with Ansible

**On the server itself**, as in the [quick start](QUICKSTART.md): `sudo ./install.sh`. The script
puts Ansible into `ansible/.venv`, because the version in Ubuntu 22.04 is too old.

**From another machine**, for one or more servers. You need `ansible-core` 2.17 or newer:

```sh
cd ansible
cp inventory.example.ini inventory.ini      # list the server
cp vars.example.yml vars.yml
ansible-playbook site.yml -e @vars.yml --ask-become-pass
ansible-playbook verify.yml --ask-become-pass
```

Running it again changes only what differs. Upgrades use the same command.

### What it does

1. Checks the Ubuntu version and the memory.
2. Installs Docker from the Ubuntu archive, unless a working Docker is there.
3. Copies the release to `/opt/vigitara/releases/`, and points `/opt/vigitara/current` to it.
4. Creates `/etc/vigitara/vigitara.env` with random secrets. They never leave the server.
5. Creates a self-signed certificate, or installs yours, in `/etc/vigitara/certs`.
6. Raises the limit for network buffers, so that bursts of UDP syslog are not lost.
7. Limits who can reach the syslog ports and, if you want, the web app.
8. Builds the images and starts the services.
9. Creates the first administrator.
10. Installs the systemd units `vigitara`, `vigitara-firewall` and `vigitara-backup.timer`.

### Variables

The most useful ones. All of them are in `ansible/roles/vigitara/defaults/main.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `vigitara_domain` | the server's name | Name in the certificate and in links |
| `vigitara_admin_email` | empty | First administrator; empty creates none |
| `vigitara_admin_password` | random | At least 12 characters |
| `vigitara_tls_cert`, `vigitara_tls_key` | empty | Files of your certificate |
| `vigitara_syslog_networks` | private networks | Who may send syslog; `[]` allows everybody |
| `vigitara_web_networks` | `[]` | Who may open the web app; `[]` allows everybody |
| `vigitara_https_port`, `vigitara_syslog_port` | 443, 514 | Ports on the server |
| `vigitara_backup_dir`, `vigitara_backup_keep_days` | `/var/backups/vigitara`, 14 | Daily backup |
| `vigitara_demo` | false | Synthetic data and public demo accounts, for a trial only |
| `vigitara_settings` | `{}` | Any setting from [Configuration](CONFIGURATION.md) |
| `vigitara_build_args` | `[]` | For example a proxy for the image build |

Put secrets into a separate file and encrypt it with `ansible-vault encrypt secrets.vault`, then add
`-e @secrets.vault --ask-vault-pass`.

### The vigitara command

```sh
sudo vigitara ps                      # state of the services
sudo vigitara logs -f collector       # follow a log
sudo vigitara restart backend
sudo vigitara verify                  # check everything from end to end
sudo vigitara backup
sudo vigitara restore FILE
```

Everything else goes to `docker compose`.

## HTTPS

With a certificate from your own CA or a public one, set both files in `vars.yml` and run the
playbook again. `vigitara_tls_cert` has to hold the whole chain.

```yaml
vigitara_tls_cert: files/siem.crt
vigitara_tls_key: files/siem.key
```

For Let's Encrypt, get the certificate with a DNS challenge, or with `certbot certonly --standalone`
while `vigitara stop frontend` frees port 80. Then copy `fullchain.pem` and `privkey.pem` to
`/etc/vigitara/certs/server.crt` and `server.key` in a deploy hook, keep the group 10001 and the mode
0640, and run `vigitara restart frontend collector`. This path is described, not tested.

Syslog over TLS uses the same certificate.

## Firewall

Docker opens published ports before UFW sees the traffic, so `ufw deny 514` has no effect on them. The
playbook therefore writes its rules into Docker's own chain `DOCKER-USER`. Look at them with
`sudo iptables -S VIGITARA`.

| Port | Used for | Open to |
|---|---|---|
| 443 tcp | Web app, API, log intake | `vigitara_web_networks` |
| 80 tcp | Redirect to 443 | `vigitara_web_networks` |
| 514 udp and tcp | Syslog, readable on the network | `vigitara_syslog_networks` |
| 6514 tcp | Syslog over TLS | `vigitara_syslog_networks` |

Outgoing connections go only to what you configure: OpenCTI, VirusTotal, a language model, a webhook.
ClickHouse and the collector's network for it have no route to the internet.

UFW still protects SSH and everything else on the server. The playbook does not change it.

## Install without Ansible

On any system with Docker and Compose 2.20 or newer:

```sh
./scripts/init-env.sh
```

Then set these values in `.env`:

```sh
APP_ENV=production
COOKIE_SECURE=true
SEED_DEMO_USERS=false
SEED_SAMPLE_DATA=false
COMPOSE_FILE=docker-compose.yml:docker-compose.tls.yml
PUBLIC_URL=https://siem.company.example
HTTP_BIND=0.0.0.0
HTTP_PORT=80
SYSLOG_BIND=0.0.0.0
SYSLOG_PORT=514
SYSLOG_TLS_CERT=/certs/server.crt
SYSLOG_TLS_KEY=/certs/server.key
```

Put `server.crt` and `server.key` into `certs/`, readable for the group 10001:

```sh
sudo chgrp 10001 certs/server.crt certs/server.key && sudo chmod 640 certs/server.crt certs/server.key
docker compose up -d --build
docker compose run --rm -it backend python -m app.cli.create_admin you@company.example "Your Name"
./scripts/verify.sh
```

You then take care of the firewall, the backup job and the size of `net.core.rmem_max` yourself.

## Behind a company proxy

Docker needs the proxy to download images ([Docker's documentation](https://docs.docker.com/engine/daemon/proxy/)),
and the image build needs it for packages:

```yaml
vigitara_build_args:
  - --build-arg
  - HTTPS_PROXY=http://proxy.company.example:3128
```

If the proxy replaces certificates, also pass `PYTHON_IMAGE` and `NODE_IMAGE` with base images that
trust your CA.

## Remove it

```sh
sudo systemctl disable --now vigitara vigitara-firewall vigitara-backup.timer
sudo vigitara down --volumes                    # deletes all data for good
sudo rm -r /opt/vigitara /etc/vigitara /usr/local/bin/vigitara /etc/sysctl.d/60-vigitara.conf
sudo rm /etc/systemd/system/vigitara*
```

Backups in `/var/backups/vigitara` stay.

## What was tested

On 25 December 2026, on Ubuntu 22.04.5 and 24.04.5 with Docker 29.1.3 and Compose 2.40.3, inside
privileged containers with systemd: a new installation with `install.sh`, a second run without changes,
the checks of `vigitara verify`, sign-in with the generated password, HTTPS, the scheduled backup
unit and a restore. On 24.04 also: the network rules, a restart of Docker and of the whole system, and
logs from a separate Ubuntu 22.04 system over TLS, without loss across that restart.

Not tested: physical or virtual machines, arm64, the change of `net.core.rmem_max` (the test
environment did not allow it), installation over SSH, and certificates from a public CA.
