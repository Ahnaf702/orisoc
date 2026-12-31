# Deploy OriSOC on Ubuntu Server 24.04, step by step

For an administrator who does this for the first time. At the end, OriSOC runs on one virtual machine, and you have
followed a test event to an alert and a case.

**This guide gives you a proof of concept.** Before real use, work through [production readiness](PRODUCTION_READINESS.md).

- [What you need](#what-you-need)
- [Step 1. Create the virtual machine](#step-1-create-the-virtual-machine)
- [Step 2. Install Ubuntu](#step-2-install-ubuntu)
- [Step 3. Prepare Ansible and get OriSOC](#step-3-prepare-ansible-and-get-orisoc)
- [Step 4. Settings and secrets](#step-4-settings-and-secrets)
- [Step 5. Check, then deploy](#step-5-check-then-deploy)
- [Step 6. Open the console](#step-6-open-the-console)
- [Step 7. From an event to a case](#step-7-from-an-event-to-a-case)
- [All commands](#all-commands)
- [Preflight messages](#preflight-messages)
- [Troubleshooting](#troubleshooting)

Replace these placeholders everywhere:

| Placeholder | Stands for |
|---|---|
| `siem.company.example` | The name of your server |
| `192.0.2.10` | Its address |
| `admin@company.example` | Your email address, to sign in to OriSOC |
| `socadmin` | Your account on Ubuntu |

## What you need

### Size

| | Small proof of concept | Production, one server, up to 500 events/s | Production, one server, up to 2,000 events/s |
|---|---|---|---|
| vCPU | 2, better 4 | 4 | 8 |
| Memory | 4 GB, better 8 GB | 16 GB | 32 GB |
| Events per second (EPS) | up to 50 | up to 500 | up to 2,000 |
| Retention | 14 days | 90 days | 90 days |
| Space for events | 10 GB | 600 GB | 2.4 TB |
| Virtual disk for the system and events | 60 GB, better 100 GB | 800 GB | 3 TB |
| Second disk for backups, 3 copies | not needed | 1.8 TB | 7 TB |
| Kind of disk | SSD | SSD, 3,000 IOPS, 150 MB/s | NVMe or SSD, 6,000 IOPS, 300 MB/s |
| Network card | 1 | 1, 1 Gbit/s | 1, 1 Gbit/s |

**Everything in this table is an estimate.** It assumes 150 bytes on disk for each event:

> space for events = EPS × 86,400 seconds × days × 150 bytes

500 EPS for 90 days is 583 GB. The disk is larger, because databases need about 30% of free space for their own work.

**What was measured**, on 2 CPUs and 8 GB of memory:

| Measured | Result |
|---|---|
| Intake of one collector | 8,600 events a second, for 30 seconds only |
| 315 rules over 5 million stored events | 3.7 seconds |
| Space for each event, with regular test data | 74 bytes |
| Memory of all services, with almost no load | 0.7 GB |
| Images on disk after the installation | 3.6 GB |

A load of hours or days, and terabytes of data, were never measured. Measure your own logs in the first week with the
query in [size of the server](DEPLOYMENT_GUIDE.md#size-of-the-server).

> **Backups need more space than people expect.** Each nightly backup is a full copy, and 14 are kept by default. With
> 583 GB of events that would be 8 TB. Set `orisoc_backup_keep_days: 3`, and copy backups to another system.

### When one server is not enough

Move to [several servers](DEPLOYMENT_GUIDE.md#option-b-several-servers) when one of these is true:

- more than 2,000 events a second for hours, or more than 3 TB of events
- collection at several sites, or over connections that fail
- an outage of the server for as long as a restore takes is not acceptable. Look at
  [databases on two servers](HIGH_AVAILABILITY.md), which was tested on one computer only.

### Network

One network card is enough. Give the server a **fixed address**, by a DHCP reservation or in the Ubuntu installer.

| Needed | Why |
|---|---|
| DNS name for the server | For the browser and the certificate. An address works for a trial. |
| Time: NTP, UDP 123 outgoing | Rules compare times. Ubuntu synchronizes by itself when it may reach a time server. |

**Incoming**

| Port | For | From |
|---|---|---|
| 22 tcp | SSH | Administrators |
| 443 tcp | Web console, logs over HTTPS | Analysts, agents |
| 80 tcp | Redirect to 443 | Analysts |
| 514 udp and tcp | Syslog | Your devices |
| 6514 tcp | Syslog over TLS | Your devices |
| 2055 udp, 6343 udp | NetFlow and IPFIX, sFlow | Switches, routers |
| 162 udp | SNMP traps | Your devices |
| 5163 udp | SNMP version 3 traps, only with that input | Your devices |

The databases (ClickHouse, PostgreSQL) open no port to the network.

**Outgoing**

| To | Port | When |
|---|---|---|
| `archive.ubuntu.com`, `security.ubuntu.com` | 80, 443 | Installation, updates |
| `registry-1.docker.io`, `auth.docker.io`, and the download servers of Docker Hub | 443 | Installation, upgrades |
| `pypi.org`, `files.pythonhosted.org` | 443 | Installation, upgrades |
| `registry.npmjs.org`, `dl-cdn.alpinelinux.org` | 443 | Installation, upgrades |
| `github.com` | 443 | To get OriSOC |
| Your DNS server | 53 | Always |
| Your time server | 123 udp | Always |
| Integrations that you turn on | mostly 443 | Only then |

### Versions

| Software | Version | You install it |
|---|---|---|
| Ubuntu Server | 24.04 LTS, 64-bit x86. 22.04 also passes the checks. | Step 2 |
| Docker Engine | 29.1.3 was tested | No, Ansible does |
| Docker Compose | 2.20 or newer; 2.40.3 was tested | No, Ansible does |
| Ansible (`ansible-core`) | 2.17 or newer; 2.21.7 was tested | No, the script does |

### Optional

OriSOC works without these. Add them later in the console or in `vault.yml`.

| Optional | Needs |
|---|---|
| A language model for the assistant | An account of a provider and its key, or your own model server. Without one, summaries come from fixed rules. |
| OpenCTI, VirusTotal | A token |
| Log sources of vendors | See the [vendor catalog](VENDOR_CATALOG.md), which says what was tested and what was not |

---

## Step 1. Create the virtual machine

**Where:** on your own computer, in a browser or in VirtualBox.

First download the Ubuntu image from <https://ubuntu.com/download/server>: *Ubuntu Server 24.04 LTS*, a file such as
`ubuntu-24.04.x-live-server-amd64.iso`.

Labels can differ a little between versions of the hypervisors. This step was written from their usual screens and
[not run](DEPLOYMENT_TEST_REPORT.md) for this release.

### VMware ESXi

1. Open `https://ADDRESS-OF-ESXI/ui` and sign in.
2. Upload the image: **Storage**, your datastore, **Datastore browser**, **Upload**, choose the ISO file.
3. **Virtual Machines**, **Create / Register VM**, **Create a new virtual machine**, **Next**.
4. Name `orisoc`. Guest OS family **Linux**. Guest OS version **Ubuntu Linux (64-bit)**. **Next**.
5. Choose the datastore, on SSD. **Next**.
6. Set the hardware:

   | Field | Proof of concept |
   |---|---|
   | CPU | 4 |
   | Memory | 8 GB (check the unit: MB or GB) |
   | Hard disk 1 | 100 GB, **Thin provisioned** |
   | Network Adapter 1 | Your network, **Connect** ticked, adapter type **VMXNET 3** |
   | CD/DVD Drive 1 | **Datastore ISO file**, choose the Ubuntu image, **Connect at power on** ticked |

7. **Next**, **Finish**. Select the machine, then **Power on**, and open its **Console**.

### Oracle VirtualBox 7

1. **New**. Name `orisoc`. ISO Image: the Ubuntu file.
2. Tick **Skip Unattended Installation** (in newer versions: untick *Proceed with Unattended Installation*).
3. Hardware: memory **8192 MB**, processors **4**.
4. Hard disk: **100 GB**, then **Finish**.
5. Select the machine, **Settings**, **Network**, Adapter 1, *Attached to*: **Bridged Adapter**, and the card of your
   computer that is connected. **OK**.
6. **Start**.

**It worked when** the console shows the Ubuntu menu, and after a minute a choice of languages.

## Step 2. Install Ubuntu

**Where:** in the console of the virtual machine. Move with the arrow keys and Tab, choose with Enter or Space.

| Screen | Do |
|---|---|
| Language, keyboard | Choose yours |
| Installer update available | **Continue without updating** |
| Type of installation | **Ubuntu Server**, not *minimized* |
| Network | Note the address behind `DHCPv4`. For a fixed one: select the card, **Edit IPv4**, **Manual**, and fill in subnet, address, gateway and name servers. |
| Proxy | Empty, unless your company needs one |
| Mirror | Wait for the test, **Done** |
| Storage | **Use an entire disk**, **Set up this disk as an LVM group** ticked |
| Storage configuration | **See the note below** |
| Confirm | **Continue**. This erases the virtual disk only. |
| Profile | Server name `siem`, username `socadmin`, and a strong password. Keep it in your password manager. |
| Ubuntu Pro | **Skip for now** |
| SSH | Tick **Install OpenSSH server** |
| Featured snaps | Choose **nothing**. In particular **not docker**: the snap does not work with OriSOC. |

> **The installer often uses only half of the disk.** On *Storage configuration*, look at the line `ubuntu-lv`. When it
> is smaller than your disk, select it, **Edit**, and type the largest size that is offered.

At the end choose **Reboot Now**. When it asks you to remove the installation medium, press Enter.

**It worked when** the console asks for a login. From now on, work from your own computer, where you can copy and paste:

```sh
ssh socadmin@192.0.2.10
```

Type `yes` at the first connection, then your password. Then update the server:

```sh
sudo apt update && sudo apt full-upgrade -y
sudo reboot
```

Connect again after a minute, and check three things:

```sh
. /etc/os-release && echo "$PRETTY_NAME"      # Ubuntu 24.04.x LTS
df -h /                                       # nearly the size of your disk
timedatectl | grep synchronized               # System clock synchronized: yes
```

If `df` shows only half of the disk, this uses the rest. It keeps your data:

```sh
sudo lvextend --resizefs --extents +100%FREE /dev/ubuntu-vg/ubuntu-lv
```

> Take a **snapshot** of the virtual machine now, named `clean ubuntu`. Then you can start again from here.

## Step 3. Prepare Ansible and get OriSOC

Ansible is the tool that installs everything. Choose one way:

| | Way A: on the server itself | Way B: from another computer |
|---|---|---|
| Good for | The first installation, one server | Several servers, or a team |
| You need | Nothing more | Linux, macOS or WSL, with Python 3.11 or newer, and SSH to the server |
| You run | `sudo ./install.sh` | `ansible-playbook` |

### Way A: on the server

**Where:** in the SSH session.

```sh
sudo apt install -y git
git clone https://github.com/Ahnaf702/orisoc.git ~/orisoc
cd ~/orisoc/ansible
```

The script installs Ansible by itself in step 5.

### Way B: from another computer

**Where:** in a terminal on that computer.

```sh
git clone https://github.com/Ahnaf702/orisoc.git ~/orisoc
cd ~/orisoc/ansible
python3 -m venv .venv
. .venv/bin/activate                          # again in every new terminal
pip install -r requirements.txt
```

Sign in with a key instead of a password, and test it:

```sh
ssh-keygen -t ed25519                         # only when you have no key yet
ssh-copy-id socadmin@192.0.2.10
ssh socadmin@192.0.2.10 hostname              # siem, without a question
```

**If you got a ZIP file** instead of using GitHub: copy it with `scp orisoc.zip socadmin@192.0.2.10:`, then
`sudo apt install -y unzip && unzip orisoc.zip`.

**It worked when** `ls` shows `deploy.yml`, `install.sh`, `inventory`, `playbooks` and `roles`.

## Step 4. Settings and secrets

**Where:** in the folder `~/orisoc/ansible`.

**4.1 The server.** Way A: nothing to do. Way B: make a list of your own. Git ignores names that begin with `production`.

```sh
cp inventory/hosts.example.ini inventory/production.ini
nano inventory/production.ini
```

```ini
[orisoc]
siem.company.example ansible_host=192.0.2.10 ansible_user=socadmin
```

Save in nano with Ctrl+O, Enter, and leave with Ctrl+X.

**4.2 The settings.**

```sh
cp inventory/group_vars/local.yml.example inventory/group_vars/local.yml
nano inventory/group_vars/local.yml
```

Change at least these three:

```yaml
orisoc_domain: siem.company.example          # without https://. For a trial without DNS: the address
orisoc_admin_email: admin@company.example
orisoc_syslog_networks: [192.0.2.0/24]       # only these networks can send logs
```

**4.3 The secrets**, in a file that Ansible Vault encrypts. You can skip this: then OriSOC creates a random first
password on the server.

```sh
cp inventory/group_vars/vault.yml.example inventory/group_vars/vault.yml
nano inventory/group_vars/vault.yml          # orisoc_admin_password: "at least 12 characters"
```

Encrypt it, and choose a password for the vault. Way A needs Ansible for this, so install it first:

```sh
sudo apt install -y python3-venv && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt    # way A only
.venv/bin/ansible-vault encrypt inventory/group_vars/vault.yml
```

**It worked when** `head -1 inventory/group_vars/vault.yml` prints `$ANSIBLE_VAULT;1.1;AES256`. To change it later:
`.venv/bin/ansible-vault edit inventory/group_vars/vault.yml`.

- Add `--ask-vault-pass` to every command from now on.
- Git ignores `local.yml`, `vault.yml` and certificates, so they are not published by accident.
- The passwords of the databases are in none of these files. They are created on the server, in
  `/etc/orisoc/orisoc.env`, and only root can read them.
- The sudo password does not belong into the vault. Ansible needs it earlier, and asks for it with `-K`.
- **You have another secret store?** Ansible can read from it, for example
  `orisoc_admin_password: "{{ lookup('ansible.builtin.env', 'ORISOC_ADMIN_PASSWORD') }}"`. This way was not tested.

## Step 5. Check, then deploy

**5.1 Check.** This changes nothing in OriSOC or the system. Way A installs Ansible into its own folder `.venv` first.

```sh
# way A
sudo ./install.sh playbooks/preflight.yml --ask-vault-pass
# way B
ansible-playbook -i inventory/production.ini playbooks/preflight.yml -K --ask-vault-pass
```

Leave out `--ask-vault-pass` when you have no vault. `-K` asks for the password of `socadmin`.

What you see, shortened:

```
- 'ok    Profile: poc'
- 'ok    Operating system: Ubuntu 24.04'
- 'ok    CPUs: 4'
- 'ok    Memory: 7936 MB'
- 'ok    Free disk: 88 GB in /var/lib'
- 'ok    Clock: synchronized'
- 'ok    Ports: free'
- 'ok    orisoc_domain: siem.company.example'
- 'ok    Certificate: self-signed, browsers will warn'
- 'ok    Download from Docker Hub: reachable'
```

| Line begins with | Means |
|---|---|
| `ok` | Nothing to do |
| `WARN` | Read it. The installation goes on. |
| `BLOCK` | Correct it first, see [Preflight messages](#preflight-messages) |

**5.2 Deploy.** One command does everything. It runs the same check first.

```sh
# way A
sudo ./install.sh --ask-vault-pass
# way B
ansible-playbook -i inventory/production.ini deploy.yml -K --ask-vault-pass
```

It takes about 3 minutes with a fast connection, and 10 or more with a slow one. *Build the images* is the longest step,
and shows nothing while it works. The end looks like this:

```
- ok    clickhouse is healthy
- ok    postgres is healthy
- ok    backend is healthy
- ok    frontend is healthy
- ok    collector is healthy
- ok    detector is healthy
- ok    inputs is healthy
- ok    web app answers at https://127.0.0.1:443
- ok    API answers and asks for a sign-in
- ok    test messages sent to port 514
- ok    UDP and TCP messages are stored (2 of 2)
- Everything works.

PLAY RECAP
localhost : ok=91  changed=34  unreachable=0  failed=0  skipped=17
```

**It worked when** you see `Everything works.` and `failed=0`.

**5.3 Run the same command again.** It must end with **`changed=0`**. That shows that the server is exactly as the
settings say. Nothing restarts.

## Step 6. Open the console

**6.1 Sign in.** Open `https://siem.company.example` in a browser on your computer.

The browser warns, because the certificate is self-signed. For a trial, choose *Advanced* and continue. For real use,
[install your own](ANSIBLE_DEPLOYMENT.md#https).

Email: the one from `local.yml`. Password: the one from `vault.yml`, or without a vault:

```sh
sudo cat /etc/orisoc/admin-password
```

**6.2 Change the password** when it was a random one: **Admin**, select your account, *New password*, save. Then:

```sh
sudo rm /etc/orisoc/admin-password
```

**6.3 Check the health.**

| Where | Shows that it works |
|---|---|
| Console: **Log sources**, Services | The collector and the detector run |
| Console: **Integrations** | No problems |
| Server: `sudo orisoc verify` | `Everything works.` |
| Server: `sudo orisoc ps` | Every service is `healthy` |

**6.4 Save the backup passphrase.** Without it, nobody can open a backup, not even you:

```sh
sudo cat /etc/orisoc/backup-passphrase       # copy it into your password manager
```

## Step 7. From an event to a case

**The quick way.** One command sends 12 invented failed sign-ins, and follows them to a closed case:

```sh
# way A
sudo ./install.sh playbooks/acceptance.yml --ask-vault-pass
# way B
ansible-playbook -i inventory/production.ini playbooks/acceptance.yml -K --ask-vault-pass
```

```
- ok    the administrator can sign in
- ok    all 12 events can be searched
- ok    they are understood as failed logons
- ok    a rule raises an alert
- ok    a case is opened from the alert
- ok    the alert is linked to the case
- ok    an event is kept as evidence
- ok    the case is closed
- ok    the alert is closed
- All steps passed.
```

The first password is needed for this. If you changed it in the console, put the new one into `vault.yml`.

**By hand, as an analyst does it:**

1. On the server, send invented sign-ins from an address that belongs to nobody:

   ```sh
   for i in $(seq 12); do
     logger --server 127.0.0.1 --port 514 --udp --tag sshd "Failed password for root from 203.0.113.9 port $((4711+i)) ssh2"
   done
   ```

2. In the console, open **Logs**, and search `src_ip:203.0.113.9`. You see 12 events with the action *logon* and the
   outcome *failure*.
3. Open **Alerts**. Within a minute there is *Brute force from one address: 203.0.113.9*. Open it. *Why this was raised*
   explains the rule.
4. Select **Open a case**, give it a title, and confirm with **Open case**.
5. In the case, look at the alert and the timeline. Then close it: choose what it was, write "test", **Close case**.

**It worked when** the alert and the case show as closed. You now have a working proof of concept.

**Next:** the [operator runbook](OPERATOR_RUNBOOK.md) for every day, [log sources](LOG_SOURCE_ONBOARDING.md), and
[production readiness](PRODUCTION_READINESS.md) before you depend on it.

## All commands

In the folder `ansible`. Way B: replace `sudo ./install.sh` with `ansible-playbook -i inventory/production.ini`, and add
`-K`. For the first line, also add `deploy.yml`.

| Task | Way A | Changes something |
|---|---|---|
| Fresh deployment, or the same again | `sudo ./install.sh` | Only what differs |
| Check before a deployment | `sudo ./install.sh playbooks/preflight.yml` | No |
| What would a new setting change? | `sudo ./install.sh playbooks/configure.yml --check --diff` | No |
| What would a new version change? | `sudo ./install.sh playbooks/release.yml --check` | No |
| Apply changed settings | `sudo ./install.sh playbooks/configure.yml` | Yes, some services restart |
| Check the services | `sudo ./install.sh playbooks/verify.yml` | Stores 2 test lines |
| Follow an event to a case | `sudo ./install.sh playbooks/acceptance.yml` | Adds a closed test case |
| Upgrade | `sudo ./install.sh playbooks/upgrade.yml` | Yes, after a backup |
| Back up now | `sudo ./install.sh playbooks/backup.yml` | Adds a file |
| Which releases are there? | `sudo ./install.sh playbooks/rollback.yml` | No |

`--check` works on a server that has OriSOC. On a fresh server it cannot, because Docker is missing; the preflight is the
check for that. Upgrade, restore and rollback are in the [runbook](OPERATOR_RUNBOOK.md).

## Preflight messages

| BLOCK or WARN | Do this |
|---|---|
| `Profile` | Set `orisoc_profile` to `poc` or `production` |
| `Operating system` | Install Ubuntu Server 24.04 |
| `Processor type ... without SSE 4.2` | ESXi: raise the EVC mode or the compatibility of the virtual machine. Proxmox and KVM: processor type *host*. |
| `systemd` | Use a complete Ubuntu Server |
| `CPUs`, `Memory` | Shut the virtual machine down, change its hardware, start it |
| `Free disk` | Use the rest of the disk with the `lvextend` command in [step 2](#step-2-install-ubuntu), or add space |
| `Disk type` | The disk says that it is not an SSD. Some hypervisors always say so. Check the datastore. |
| `Clock` | `timedatectl` must say *synchronized: yes*. Allow UDP 123, or put your server into `/etc/systemd/timesyncd.conf` (`NTP=...`), then `sudo systemctl restart systemd-timesyncd`. |
| `Docker ... snap` | `sudo snap remove docker` |
| `Ports ... already used` | `sudo ss -lntup` shows the program. Often it is a web server: `sudo systemctl disable --now apache2 nginx`. |
| `orisoc_domain`, `orisoc_admin_email` | They are still the example. Set them in `local.yml`. |
| `DNS` | A warning. Add an A record for the name. For a trial, a line in the hosts file of your computer is enough. |
| `orisoc_admin_password` | At least 12 characters |
| `Certificate` | The message says it: wrong key, wrong name, or it expires within 14 days |
| `Demo data`, `Backup`, `Log senders` | Production only. Set what the message names. |
| `Monitoring` | A warning. Turn it on, or watch the server with your own tools. |
| `Download from ...` | A firewall or proxy blocks it. Allow the address, or see [proxy](ANSIBLE_DEPLOYMENT.md#behind-a-company-proxy). When all images are on the server already: `orisoc_offline: true`. |

## Troubleshooting

| What you see | Do this |
|---|---|
| `Run this with sudo` | Way A needs `sudo` in front |
| `Permission denied (publickey,password)` | Way B: test `ssh socadmin@192.0.2.10` alone. Check `ansible_user`. |
| `Missing sudo password` | Add `-K` |
| `Attempting to decrypt but no vault secrets found` | Add `--ask-vault-pass` |
| YAML errors | Two spaces before a value, a space after each colon, no tabs |
| *Build the images* fails | Mostly the network. Run the preflight again, then the same command: finished parts are kept. |
| A service is not healthy | `sudo orisoc ps`, then `sudo orisoc logs --since 10m NAME` |
| The browser cannot connect | From your computer: `curl -vk https://192.0.2.10`. If that fails, check the bridged network and `orisoc_web_networks`. |
| The clock of the virtual machine is wrong | Correct it, then look for new events. Search uses the time of the event. |
| No alert after a minute | Logs has the events? Then `sudo orisoc logs --since 5m detector` |
| You want to start again | Go back to the snapshot `clean ubuntu`, or [remove OriSOC](ANSIBLE_DEPLOYMENT.md#remove-it) |

More in [Troubleshooting](TROUBLESHOOTING.md).
