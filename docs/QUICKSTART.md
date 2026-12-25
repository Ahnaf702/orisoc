# Quick start on a fresh Ubuntu server

From an empty Ubuntu Server 22.04 or 24.04 to the first alert. The installation itself takes about
five minutes, mostly for downloads.

## Before you start

- A server with 4 CPU cores, 8 GB of memory and 50 GB of disk. 4 GB of memory is enough for a trial.
- A user with `sudo`, and access to the internet for Ubuntu, Docker Hub, PyPI and npm packages.
- A name for the server in DNS, such as `siem.company.example`. An IP address works too.

## 1. Get the code

Copy or clone this repository to the server, for example to `~/eventscope`.

## 2. Set the domain and the administrator

```sh
cd ~/eventscope/ansible
cp vars.example.yml vars.yml
nano vars.yml
```

Set `eventscope_domain` and `eventscope_admin_email`. Check `eventscope_syslog_networks`: only these
networks can send syslog.

## 3. Install

```sh
sudo ./install.sh
```

At the end you see the checks:

```
ok    clickhouse is healthy
...
ok    UDP and TCP messages are stored (2 of 2)
Everything works.
```

Run them again at any time with `sudo eventscope verify`.

## 4. Sign in

```sh
sudo cat /etc/eventscope/admin-password
```

Open `https://siem.company.example`. The browser warns about the certificate, because it is
self-signed until you [install your own](INSTALLATION.md#https). Change the password under Admin, then
delete the file.

## 5. Send the first logs

On another Linux server, for a first test:

```sh
logger --server siem.company.example --port 514 --udp --tag sshd \
  "Failed password for root from 203.0.113.9 port 4711 ssh2"
```

Open Log sources. The server appears under Unknown senders. Select Add as source, and give it a name.

To send everything from that server, encrypted, see [Log sources](LOG_SOURCES.md#linux).

## 6. Raise the first alert

Send ten failed logons within five minutes:

```sh
for i in $(seq 12); do
  logger --server siem.company.example --port 514 --udp --tag sshd \
    "Failed password for root from 203.0.113.9 port $((4711 + i)) ssh2"
done
```

Within a minute, "Brute force from one address: 203.0.113.9" is under Alerts.

## Next

- [Connect your log sources](LOG_SOURCES.md)
- [Add OpenCTI, VirusTotal or a language model](INTEGRATIONS.md)
- Create accounts for your analysts under Admin, and give them the [guide for analysts](ANALYST_GUIDE.md)
