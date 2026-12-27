# Proof of concept or production?

**A fresh installation is a proof of concept.** It works, and it is not ready to protect a company. This page says what is
missing, and how to check it.

- [The difference](#the-difference)
- [The stricter check](#the-stricter-check)
- [What production needs](#what-production-needs)
- [What one server cannot do](#what-one-server-cannot-do)
- [Before you go live](#before-you-go-live)

## The difference

| | Proof of concept | Production |
|---|---|---|
| Purpose | Learn, show, test rules with a few sources | Somebody depends on it |
| Server | 2 to 4 vCPU, 4 to 8 GB | From 4 vCPU, 16 GB, SSD, [sized](DEPLOY_UBUNTU_24_04.md#size) for your logs |
| Certificate | Self-signed | Your CA or a public one |
| Who reaches the console | The whole network | Only analysts, behind a VPN or proxy with a second factor |
| Who sends logs | Private networks | Your real networks only |
| Backups | On the same disk | Also on another system, and restored once as a test |
| Monitoring | You look at it | Another system reports an outage |
| Outage of the server | Does not matter | Agreed with those who depend on it |
| Load | Some events | Tested with your real rate, for days |

## The stricter check

```yaml
# inventory/group_vars/local.yml
orisoc_profile: production
```

The [preflight](DEPLOY_UBUNTU_24_04.md#preflight-messages) then stops when the server has less than 4 vCPU, 16 GB of memory
or 200 GB of free disk, when the clock is not synchronized, when there is no certificate of your own, when demo data is on,
when backups are off or not encrypted, or when everybody may send logs.

**Passing it does not make an installation ready for production.** It finds what a program can find. The list
[below](#before-you-go-live) is for people.

## What production needs

**HTTPS.** Install [your certificate](ANSIBLE_DEPLOYMENT.md#https) with the whole chain. Syslog over TLS on port 6514 uses
it too. Prefer that to port 514, where everybody on the way can read the logs.

**Access.** OriSOC has passwords, roles and a sign-in limit. **It has no second factor and no single sign-on.** Put a VPN or
an identity-aware proxy in front, and set `orisoc_web_networks`. One account for each person, with the smallest role that
works. SSH with keys only. See [security hardening](SECURITY_HARDENING.md).

**Storage.** The databases are in Docker volumes under `/var/lib/docker/volumes`, and survive restarts, upgrades and new
containers. Give that folder its own SSD volume, formatted before the installation, and `/var/backups` another one. The data
is not encrypted on disk: use LUKS or the encryption of the hypervisor if you need that.

**Retention.** 90 days by default. Set it by law, contract and disk, for each source. Longer storage at low cost:
[cold storage](DEPLOYMENT_GUIDE.md#cold-storage).

**Monitoring.** `orisoc_monitoring: true`, an Alertmanager so that somebody is told, and a check from outside.

**Backup and recovery.** Nightly full copies, encrypted. By default you lose up to 24 hours of data when the server is lost.
More often: `orisoc_backup_time`. Snapshots of the virtual machine are a help before an upgrade, and no backup.

**Upgrades.** The console is away for less than a minute. A failed upgrade goes back by itself. Try each one on a test server
first.

**Response actions** are simulated until you turn on live ones. Keep it so until the rules are quiet and
`RESPONSE_PROTECTED` lists your important systems.

**External language models** are off until an administrator turns one on. Read the [policy](AI_INTEGRATION_GUIDE.md) first:
decide which data may leave your network.

## What one server cannot do

| Limit | Consequence | What has to change |
|---|---|---|
| One machine | When it fails, there is no console, no detection and no UDP syslog until it is back | Restart by the hypervisor (vSphere HA) covers a failed host. It does not cover damaged data. |
| One copy of each database | A lost disk means a restore, with the loss since the last backup | ClickHouse with Keeper and replicated tables, PostgreSQL with a replica and failover. **Planned, not in OriSOC today.** The migrations have to change for it. |
| One place that takes logs | Logs over UDP get lost during an outage | [Remote collectors](DEPLOYMENT_GUIDE.md#remote-collectors-with-ansible) with a disk spool, two behind a load balancer. Available today. |
| CPU, memory and disk of one machine | Slow searches, late alerts | A larger machine first, then a separate database server, then shards |
| One backend and one detector | A failed process | `--scale backend=2 --scale detector=2`, on the same server. Available today. |

So today OriSOC is **not highly available**. If you cannot accept some hours of outage, plan the database cluster as a
project of its own, or keep your present SIEM next to OriSOC.

## Before you go live

Do these on **your** server, and write down the date and who did it. The project cannot do them for you: the
[test report](DEPLOYMENT_TEST_REPORT.md) shows which of them have not been run for this release at all.

| | Check | Critical |
|---|---|---|
| ☐ | Deployed on your hypervisor, preflight passes with `orisoc_profile: production` | yes |
| ☐ | Browser opens the console without a warning | yes |
| ☐ | From another network, only the ports that you want are open: `nmap -p- siem.company.example` | yes |
| ☐ | `acceptance.yml` passes | yes |
| ☐ | After a reboot, `acceptance.yml -e recheck=yes` passes | yes |
| ☐ | A backup from the other system was restored on a second server, and the time was written down | yes |
| ☐ | Your real log rate, or twice that, for at least 3 days: no loss, disk grows as planned, rules on time | yes |
| ☐ | Your real log sources are understood: few events without a type | yes |
| ☐ | An outage of the server reaches a person | yes |
| ☐ | VPN or proxy with a second factor in front of the console | yes |
| ☐ | A security test by somebody who did not build it | yes |
| ☐ | An upgrade was tried on a test server | |
| ☐ | Passphrase, settings and keys are stored elsewhere | yes |
| ☐ | Somebody is responsible for the runbook, and somebody replaces them | |

**While a critical line is open, call it a proof of concept or a pilot, not production.**
