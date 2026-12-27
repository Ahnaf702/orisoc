# Appliance guide

OriSOC as a ready virtual machine: an OVA file with Ubuntu Server 24.04 LTS and everything that OriSOC needs. Import it,
start it, and open the address that its console shows. No internet is needed.

- [What is inside](#what-is-inside)
- [Import](#import)
- [The first start](#the-first-start)
- [Sign in](#sign-in)
- [Before you use it for real data](#before-you-use-it-for-real-data)
- [Send logs to it](#send-logs-to-it)
- [Network, name and address](#network-name-and-address)
- [More disk, memory or processors](#more-disk-memory-or-processors)
- [Updates](#updates)
- [Problems](#problems)
- [What was tested](#what-was-tested)
- [Build the OVA yourself](#build-the-ova-yourself)

## What is inside

| | |
|---|---|
| Operating system | Ubuntu Server 24.04 LTS, the official cloud image, with all updates of the day it was built |
| OriSOC | The version in the name of the file, installed with the normal [Ansible installer](ANSIBLE_DEPLOYMENT.md) |
| Services | ClickHouse, PostgreSQL, collector, detector, inputs, backend with the assistant, web console with HTTPS. Prometheus and Grafana are included, and off. |
| Also | Docker, the VMware guest tools, firewall rules for the ports of the platform, a nightly encrypted backup, time synchronization |
| Virtual hardware | 4 processors, 12 GB of memory, a 120 GB disk that only uses what is written, one network card (E1000) |
| Not inside | Passwords, keys, certificates, logs or demo data. Every appliance makes its own at its first start. |

The OVA is 3.4 GB. The disk uses about 7 GB after the import, and grows with your data.

## Import

**VMware ESXi** (6.7 or newer): in the host client, Virtual Machines, **Create / Register VM**, *Deploy a virtual machine
from an OVF or OVA file*. Choose the file, a datastore, the network for "VM Network", and *Thin* disk provisioning.
Leave *Power on automatically* on.

**VMware Workstation** (15 or newer) and **Fusion**: File, **Open**, choose the OVA, give it a name, **Import**. If
Workstation reports that the file does not conform to the OVF specification, select **Retry**: it then imports with
relaxed checks.

**Oracle VirtualBox** (7 or newer): File, **Import Appliance**, choose the file, accept the license, **Finish**. The
network card is attached as a **Bridged Adapter**, so other computers can reach the appliance. Check under Settings,
Network that it is bridged to the right card of your computer. With NAT instead, only your own computer can reach it,
through a port forwarding rule (host port 8443 to guest port 443).

The appliance gets its address from DHCP. For a fixed address, see [below](#network-name-and-address).

## The first start

Switch it on and watch its console. The first start takes 3 to 10 minutes. It:

1. makes the disk use all of its size,
2. creates new SSH keys and a random first password for the account `socadmin`,
3. creates the passwords of the databases, the keys of the platform and the backup passphrase,
4. creates a self-signed certificate for the address that it got,
5. starts all services, and creates the first administrator of OriSOC with a random password.

Then the console shows:

```
OriSOC — AI-Powered Security Operations Center

  Web console:   https://192.168.1.50
  First sign-in: admin@orisoc.local, password: sudo cat /etc/orisoc/admin-password

  Sign in here or over SSH as socadmin, password Xb7kQ2mPz9LwRt
  You have to choose a new password at the first sign-in.
```

Press Enter on the console to show the newest state. Each later start takes about a minute.

## Sign in

1. **The server.** Sign in on the console, or over SSH, as `socadmin` with the password from the console, and choose
   a new one. The console stops showing the old one.
2. **The password of the web console:** `sudo cat /etc/orisoc/admin-password`
3. **The web console.** Open `https://ADDRESS`. Your browser warns about the self-signed certificate; continue, or
   [use your own certificate](#network-name-and-address). Sign in as `admin@orisoc.local`.
4. Under **Admin**, change the address and the password of this account, and create accounts for your analysts with
   the roles analyst or viewer.

## Before you use it for real data

- **Back up the secrets.** Copy `/etc/orisoc/orisoc.env` and `/etc/orisoc/backup-passphrase` to your password manager.
  Without them, backups and stored credentials cannot be opened.
- **SSH with keys:** add your key to `/home/socadmin/.ssh/authorized_keys`, then set `PasswordAuthentication no` in
  `/etc/ssh/sshd_config.d/10-orisoc.conf` and run `sudo systemctl restart ssh`.
- **A certificate of your own** and a name in your DNS: see below.
- **Backups** are written to `/var/backups/orisoc` every night. Copy them to another system; a backup on the same
  disk does not survive the loss of the disk. [Backup and restore](BACKUP_RESTORE.md).
- **Size.** 4 processors and 12 GB of memory carry a few thousand events a second. See the
  [deployment guide](DEPLOYMENT_GUIDE.md#size-of-the-server).
- Read [Security hardening](SECURITY_HARDENING.md).

## Send logs to it

| From | To the appliance |
|---|---|
| Syslog over UDP or TCP | Port 514 |
| Syslog over TLS | Port 6514 |
| HTTPS, webhooks, agents | Port 443, with the key of a log source |
| NetFlow and IPFIX, sFlow, SNMP traps | UDP ports 2055, 6343, 162 |

The appliance takes syslog, flows and traps only from private networks (10.0.0.0/8, 172.16.0.0/12,
192.168.0.0/16). The [integration guide](INTEGRATION_GUIDE.md) and the
[onboarding guide](LOG_SOURCE_ONBOARDING.md) show the rest.

## Network, name and address

**A fixed address.** Edit `/etc/netplan/01-orisoc.yaml`:

```yaml
network:
  version: 2
  ethernets:
    all-cards:
      match: {name: "e*"}
      addresses: [192.168.1.50/24]
      routes: [{to: default, via: 192.168.1.1}]
      nameservers: {addresses: [192.168.1.10]}
```

Run `sudo netplan apply`, then `sudo orisoc-appliance-setup`, which makes a certificate for the new address.

**A name.** Add it to your DNS, then run `sudo orisoc-appliance-setup siem.company.example`.

**Your own certificate.** Put the certificate with its chain and the key on the appliance, then:

```sh
sudo nano /opt/orisoc-source/ansible/inventory/group_vars/local.yml
#   orisoc_domain: siem.company.example
#   orisoc_tls_cert: /root/siem.crt
#   orisoc_tls_key: /root/siem.key
sudo /opt/orisoc-source/ansible/install.sh
```

All settings of the installer are in the [Ansible guide](ANSIBLE_DEPLOYMENT.md). `orisoc-appliance-setup` writes to the
log `/var/log/orisoc-appliance-setup.log`.

## More disk, memory or processors

Switch the appliance off and change the machine in your hypervisor. Memory and processors are used at the next start.
For a larger disk, start it, then:

```sh
sudo growpart /dev/sda 1 && sudo resize2fs /dev/sda1
```

Use `lsblk` first if your disk has another name, such as `/dev/vda` or `/dev/nvme0n1`.

## Updates

**Ubuntu:** `sudo apt update && sudo apt upgrade`. The appliance does not update itself.

**OriSOC:** replace the checkout and run the installer. It makes a backup first, and goes back by itself when the new
version does not start:

```sh
cd /opt/orisoc-source && sudo git pull
sudo ./ansible/install.sh playbooks/upgrade.yml
```

An update needs the internet, to build the new images. [Upgrades](UPGRADING.md) lists what changed between versions.

## Problems

| Symptom | What to do |
|---|---|
| The console says that the first start failed | Read `/var/log/orisoc-appliance-setup.log`, correct the cause, run `sudo orisoc-appliance-setup` |
| No address on the console | The network card is not connected, or there is no DHCP. Set a fixed address. |
| The web console is not reachable from other computers | VirtualBox: use a bridged adapter. Elsewhere: check that the address is in your network, and that nothing blocks port 443. |
| ClickHouse does not start | The processor needs SSE 4.2. Some hypervisors hide it with an old CPU compatibility mode; turn that off. |
| Everything is slow | Give it more memory. `orisoc ps` and `docker stats` show what uses it. |
| The first start fails because services are "unhealthy" on a very slow host | `sudo touch /var/lib/orisoc-appliance/slow-host`, then `sudo orisoc-appliance-setup`. The health checks then wait longer. |
| Anything else | `sudo orisoc verify`, then [Troubleshooting](TROUBLESHOOTING.md) |

`orisoc` is the command for the services: `sudo orisoc ps`, `sudo orisoc logs -f backend`, `sudo orisoc restart`.

## What was tested

On 27 December 2026, with the OVA of version 0.4.0:

| Test | Result |
|---|---|
| Build: installation with the normal installer inside the image, its 11 checks | All passed |
| Seal: no settings, secrets, keys, certificates, machine ID, volumes or backups left in the image | Checked on the disk |
| First start of a copy: own keys, passwords, certificate for its DHCP address; 11 checks | All passed at the first try |
| Second start, then use from outside: sign-in with the generated password, no demo accounts, 315 rules, catalog, syslog over TCP stored and parsed, a brute-force alert, an analyst account and its permissions, the assistant with evidence | 14 of 14 passed |
| SSH with the console password | Works, and forces a new password |
| VirtualBox 7.0: reading and importing the OVA | 4 CPUs, 12 GB, LSI Logic SCSI, bridged E1000, disk identical after import |
| The disk in the OVA | Identical, block by block, to the tested image |

Not tested: starting it in VMware ESXi, Workstation or VirtualBox. The tests ran in QEMU without hardware
virtualization, which is about ten times slower than a real host; there the first start took an hour, and the services
needed the [option for slow hosts](#problems). Expect 3 to 10 minutes on a real host.

## Build the OVA yourself

On an Ubuntu or Debian computer with 40 GB of free space and the internet:

```sh
git clone https://github.com/Ahnaf702/orisoc.git && cd orisoc
sudo appliance/build.sh
```

It takes about 30 minutes with KVM, and hours without. [appliance/build.sh](../appliance/build.sh) explains each step.
