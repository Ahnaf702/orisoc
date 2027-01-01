# Proof of concept or production?

**A fresh installation is a proof of concept.** It works, and it is not ready to protect a company. This page says what is
missing, and how to check it.

- [The decision for 0.7.0](#the-decision-for-070)
- [The difference](#the-difference)
- [The stricter check](#the-stricter-check)
- [What production needs](#what-production-needs)
- [What one server cannot do](#what-one-server-cannot-do)
- [Before you go live](#before-you-go-live)

## The decision for 0.7.0

**Not released for production. Ready for a pilot with copies of events**, next to the systems that protect you today. 1 January 2027.

| What is missing | Why it matters | Who has to do it |
|---|---|---|
| A real bank system, switch, ATM or security module sent nothing yet | Fields can have other names than in our format | Owner of each system, with a week of events to compare |
| No load for days. 8,600 syslog lines a second were measured for 30 seconds in version 0.4, and about 1,000 events a second over HTTPS with reports at the same time in 0.7, on two processors. | Nobody knows when the disk, the memory or the detection falls behind | Operations, at the planned and at double rate |
| PostgreSQL has no automatic failover, there is no second site and ClickHouse has no shards | An outage waits for a person, and the last change before a crash can be lost: one of 387 cases in our test. The loss of a building is the loss of everything since the last backup elsewhere. | Management decides which outage is acceptable. See [High availability](HIGH_AVAILABILITY.md). |
| Active Directory, a commercial identity provider, a real mail server | Everybody signs in there | Team for identities |
| Jira, ServiceNow, Fleet, a cloud storage, HDFS | Only simulators or an open-source program answered | Owner of each system, with `verify_live` |
| A large language model was never graded | Drafts can be wrong in a convincing way | Lead of the SOC, see the [evaluation report](AI_EVALUATION_REPORT.md) |
| No connection to key services or security modules | The keys are in `.env` | Security architecture: accept it, encrypt the disk, or wait |
| No penetration test | Everything above was tested by its builders | Somebody independent |
| The amounts and times in the payment rules are ours | Too many alerts, or too few | Fraud team |
| **No obligation is approved.** Only 2 of 65 texts were read at their publisher. | Retention, deadlines and messages to authorities would rest on our reading | Legal and compliance people of the bank. See [what waits for them](COMPLIANCE_GUIDE.md#what-waits-for-your-legal-people). |
| The independent copy of the audit log goes nowhere yet | An administrator of the server could change history | Somebody outside of the team that runs OriSOC, with a [receiver](AUDITOR_GUIDE.md#an-independent-copy-of-the-audit-log) |
| Nobody outside has looked at the controls, the reports or the samples | We checked our own work | An auditor |
| The Bengali words of reports | A wrong word in a report to the board | A native speaker who knows the field |
| Owners, policies and contracts | A tool has no responsibility | Management. See the [register](SOC2_REGISTER.md). |

The technical gaps, one by one, are in the [capability matrix](CAPABILITY_MATRIX.md).

### A pilot of two to four weeks

1. Five to ten sources that differ: one payment system, a directory, a firewall, a server with Linux and one with Windows, a database, the VPN.
2. Your certificate, your identity provider, your mail. One emergency account.
3. Response stays in simulation. Language models stay local or off.
4. Write down goals before you begin: events a day, delay until an alert, how many alerts a person can handle, time to restore, and how much may be lost.
5. Restore a large backup on another computer, and write down the time.
6. Pull the plug: the server, a collector, the identity provider, the mail server.
7. Compare each day with the source: `Payments → Complete days`, and the number of lines at the source.
8. Let somebody attack it who did not build it.
9. Decide with the figures. "No alert was missed" needs a test attack that should have raised one.

## The difference

| | Proof of concept | Production |
|---|---|---|
| Purpose | Learn, show, test rules with a few sources | Somebody depends on it |
| Server | 2 to 4 vCPU, 4 to 8 GB | From 4 vCPU, 16 GB, SSD, [sized](DEPLOY_UBUNTU_24_04.md#size) for your logs |
| Certificate | Self-signed | Your CA or a public one |
| Who reaches the console | The whole network | Only analysts, with a second factor or single sign-on, and best behind a VPN |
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

**Access.** Require a [second factor](ADMIN_GUIDE.md#sign-in) for everybody, or connect your identity provider with OpenID
Connect or SAML, or your directory, and test the emergency accounts. A VPN in front and `orisoc_web_networks` are still a good idea. One account for each person, with the smallest role that
works. SSH with keys only. See [security hardening](SECURITY_HARDENING.md).

**Storage.** The databases are in Docker volumes under `/var/lib/docker/volumes`, and survive restarts, upgrades and new
containers. Give that folder its own SSD volume, formatted before the installation, and `/var/backups` another one. The data
is not encrypted on disk: use LUKS or the encryption of the hypervisor if you need that.

**Retention.** 90 days by default. Set it by law, contract and disk, for each source. Longer storage at low cost:
[cold storage](DEPLOYMENT_GUIDE.md#cold-storage).

**Monitoring.** `orisoc_monitoring: true`, an address in `MONITORING_EMAIL_TO` so that somebody is told, `CANARY_MINUTES: 5`,
and a check from outside. See [problems of the platform](ADMIN_GUIDE.md#problems-of-the-platform-itself).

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
| One copy of each database | A lost disk means a restore, with the loss since the last backup | [Databases on two servers](HIGH_AVAILABILITY.md). Built and tested on one computer, **not yet on three real ones**. |
| One place that takes logs | Logs over UDP get lost during an outage | [Remote collectors](DEPLOYMENT_GUIDE.md#remote-collectors-with-ansible) with a disk spool, two behind a load balancer. Available today. |
| CPU, memory and disk of one machine | Slow searches, late alerts | A larger machine first, then a separate database server, then shards |
| One backend and one detector | A failed process | `--scale backend=2 --scale detector=2`, on the same server. Available today. |

So an ordinary installation is **not highly available**. If you cannot accept some hours of outage, plan and test the
database cluster as a project of its own, or keep your present SIEM next to OriSOC.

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
| ☐ | Everybody has a second factor or uses single sign-on, and an emergency account was tried | yes |
| ☐ | A test message of every channel, and one of the monitoring, reached a person | yes |
| ☐ | A security test by somebody who did not build it | yes |
| ☐ | An upgrade was tried on a test server | |
| ☐ | Passphrase, settings and keys are stored elsewhere | yes |
| ☐ | Somebody is responsible for the runbook, and somebody replaces them | |

**While a critical line is open, call it a proof of concept or a pilot, not production.**
