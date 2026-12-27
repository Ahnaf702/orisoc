# Quick start on a fresh Ubuntu server

From an empty Ubuntu Server 22.04 or 24.04 to the first alert. The installation itself takes about
five minutes, mostly for downloads. **New to this?** [Step by step](DEPLOY_UBUNTU_24_04.md) also shows how to
create the virtual machine and install Ubuntu. To try OriSOC on a laptop instead, use
[Docker Compose](DEPLOYMENT_GUIDE.md#with-docker-compose).

## Before you start

- A server with 4 CPU cores, 8 GB of memory and 50 GB of disk. 4 GB of memory is enough for a trial.
- A user with `sudo`, and access to the internet.
- A name for the server in DNS, such as `siem.company.example`. An IP address works too.

## 1. Get the code

```sh
git clone https://github.com/Ahnaf702/orisoc.git ~/orisoc
```

For a private repository, GitHub asks for a [deploy key or token](GITHUB_GUIDE.md#use-the-private-repository-on-a-server).
You can also copy the folder to the server.

## 2. Set the domain and the administrator

```sh
cd ~/orisoc/ansible
cp inventory/group_vars/local.yml.example inventory/group_vars/local.yml
nano inventory/group_vars/local.yml          # change these three
```

```yaml
orisoc_domain: siem.company.example
orisoc_admin_email: you@company.example
orisoc_syslog_networks: [10.0.0.0/8, 192.168.0.0/16]    # only these can send logs
```

## 3. Install

```sh
sudo ./install.sh playbooks/preflight.yml    # looks, changes nothing
sudo ./install.sh                            # stops at the first check that says BLOCK
```

The [preflight messages](DEPLOY_UBUNTU_24_04.md#preflight-messages) say what to correct. At the end you see the checks, and "Everything works". Run them again at any time with
`sudo orisoc verify`.

## 4. Sign in

```sh
sudo cat /etc/orisoc/admin-password
```

Open `https://siem.company.example`. The browser warns about the certificate, because it is
self-signed until you [install your own](ANSIBLE_DEPLOYMENT.md#https). Change the password under Admin, then
delete the file.

## 5. Send the first logs

On another Linux server, for a first test:

```sh
logger --server siem.company.example --port 514 --udp --tag sshd \
  "Failed password for root from 203.0.113.9 port 4711 ssh2"
```

Open Log sources. The server appears under Unknown senders. Select Add as source, and give it a name.

To send everything from that server, encrypted, see the [connector catalog](CONNECTOR_CATALOG.md#linux).

## 6. Raise the first alert

Send ten failed logons within five minutes:

```sh
for i in $(seq 12); do
  logger --server siem.company.example --port 514 --udp --tag sshd \
    "Failed password for root from 203.0.113.9 port $((4711 + i)) ssh2"
done
```

Within a minute, "Brute force from one address: 203.0.113.9" is under Alerts.

To check the whole way from an event to a closed case: `sudo ./install.sh playbooks/acceptance.yml`.

## Next

- Keep it running with the [operator runbook](OPERATOR_RUNBOOK.md), and read [production readiness](PRODUCTION_READINESS.md)
  before you depend on it
- [Connect your log sources](CONNECTOR_CATALOG.md)
- [Add OpenCTI, VirusTotal or indicator lists](THREAT_INTELLIGENCE_GUIDE.md)
- [Keep a copy of the backup passphrase](BACKUP_RESTORE.md#the-passphrase) somewhere else
- Create accounts for your analysts under Admin, and give them the [guide for analysts](ANALYST_GUIDE.md)
