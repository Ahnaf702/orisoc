# Incident response guide

- [From alert to closed case](#from-alert-to-closed-case)
- [Response actions](#response-actions)
- [Turn on live actions](#turn-on-live-actions)
- [Connect a SOAR, EDR or script](#connect-a-soar-edr-or-script)
- [Block lists for firewalls](#block-lists-for-firewalls)
- [Assets and vulnerabilities](#assets-and-vulnerabilities)
- [Reports](#reports)

## From alert to closed case

![A case with its analysis](images/case.png)

| Step | In the web app | Who |
|---|---|---|
| 1. Look | Open the alert. Its risk shows every reason. Read "Why this was raised" and the events. | Analyst |
| 2. Decide | Harmless: close it as false positive, with a note. Otherwise select Open a case. | Analyst |
| 3. Collect | Add related alerts, events, indicators, links and notes to the case. An event is copied with its SHA-256, so it stays after the log has expired. | Analyst |
| 4. Understand | Look at the related cases and the [attack chain](ANALYST_GUIDE.md#attack-chains). Select Analyze, or [ask the assistant](ASSISTANT_GUIDE.md#work-through-an-incident). Check the observations: each one opens its events. Treat hypotheses as questions. | Analyst |
| 5. Contain | Request [response actions](#response-actions). Set the status to Contained. | Analyst asks, another person approves |
| 6. Escalate | Raise the level: tier 1, tier 2, incident management | Analyst |
| 7. Close | Say what it was (real, false positive, harmless, duplicate) and what was done. The alerts of the case close with it. | Analyst |
| 8. Report | Select Write report for the investigation report as PDF and CSV | Analyst |

The timeline of a case holds everything in order: events, alerts, notes, evidence, changes with their
author, and actions. Nothing in it can be edited afterwards.

## Response actions

**Everything starts in simulation.** An action is checked, recorded, and changes nothing. That is the default,
and it needs no approval, because nothing happens.

| Action | Simulation | OriSOC itself | Outside system |
|---|---|---|---|
| Block or unblock an address, domain, URL, file hash (MD5, SHA-256) | Yes | [Block list](#block-lists-for-firewalls) | Webhook |
| Isolate a computer, end the isolation | Yes | | Webhook |
| Lock or unlock an account, end its sessions | Yes | | Webhook |
| Add an account to a group, or remove it | Yes | | Webhook |
| Run an approved program | Yes | | Webhook |
| Escalate the case | Yes | Yes | |
| Send a message to the response team | Yes | Notification webhook | |

Every action shows its mode, its status and its result:

| Status | Meaning |
|---|---|
| waiting | Somebody has to approve it |
| done | Carried out, or simulated. The result says which. |
| failed | It did not work. The result says why. |
| rejected, expired | It was not approved, or not in time |
| rolled back | Its opposite was carried out later |

**Undo** asks for the opposite action, which needs an approval too when it is live. Ending sessions, running a
program and sending a message cannot be undone.

**The record.** Each step is written to a chain in PostgreSQL: every entry holds a hash of the one before, and a
trigger refuses changes and deletions. The page Response checks the chain. The database administrator could
still replace the whole chain, so copy backups to a system that this person cannot change.

## Turn on live actions

Do this after some weeks of simulation, when you know what your analysts ask for.

```sh
RESPONSE_MODE=live
RESPONSE_PROTECTED=10.0.0.1,dc01,dc02,admin@company.example,company.example,8.8.8.8
```

A live action then runs only if all of this is true:

1. The person has the permission `response:request`.
2. The target is valid, and is not on the list `RESPONSE_PROTECTED`. **Put your domain controllers, gateways,
   DNS servers, own domains and emergency accounts there first.** Networks larger than a /16 are always
   refused.
3. **Another person** with `response:approve` approves it within `RESPONSE_APPROVAL_HOURS` (24). For a team of
   one, `RESPONSE_SELF_APPROVAL=true` allows the same person, and the record shows that.
4. Programs are on the list `RESPONSE_APPROVED_PROGRAMS`.

The assistant can neither request nor approve anything.

## Connect a SOAR, EDR or script

OriSOC does not hold administrator passwords for your systems. It sends a signed request to one address
of yours, and the system there does the work:

```sh
RESPONSE_WEBHOOK_URL=https://soar.company.example/orisoc
RESPONSE_WEBHOOK_SECRET=...          # openssl rand -hex 32
```

```http
POST /orisoc
Idempotency-Key: 0f6c...
X-OriSOC-Signature: sha256=...

{"id": "0f6c...", "tenant": "default", "action": "isolate_host", "target": "ws-017", "parameters": {},
 "reason": "Malware found", "requested_by": "analyst@company.example",
 "approved_by": "lead@company.example", "sent_at": "2026-12-25T10:15:00+00:00"}
```

The receiver has to check the signature over the unchanged body, answer with 2xx when it accepts the
request, and carry out the same `Idempotency-Key` only once. A minimal check in Python:

```python
expected = "sha256=" + hmac.new(SECRET, request_body, hashlib.sha256).hexdigest()
if not hmac.compare_digest(expected, signature):
    return 403
```

"The outside system accepted the request" means exactly that. Whether the computer is really isolated,
you see there.

**Status.** The signed request was tested with a receiver written for the test. No real SOAR or EDR product
was connected.

## Block lists for firewalls

Most firewalls and proxies can download a list of addresses, domains or URLs: FortiGate as "external
block list", Palo Alto Networks as "external dynamic list". The page Response shows the addresses of your
lists to people who may approve:

```
https://siem.company.example/api/v1/blocklists/default/SECRET/ip.txt
```

The address contains a secret and needs no password. Set the firewall to update every few minutes, and add
a rule there that denies what is on the list. Tested as a download, not with a real firewall.

## Times and service levels

Each case shows five steps: taken by somebody, assessed, contained, recovered and closed. The first and the last three
come from the work on the case, or from **Done now**. The first time counts, also when the case is opened again.

**Quick reports → Service levels** holds the targets for each severity, the working hours with time zone and holidays, and the
severities that are worked on around the clock. Only working time counts for the others. **Pause the time** while a case
waits for somebody outside. Time in which a case was closed does not count either. When a step is late, the route
"Cases" gets one message. The figures are medians with the number of cases behind them. A step that nobody wrote down
is shown as missing, and is in no average.

## Evidence packages

**Evidence package** on a case makes a ZIP file for somebody who has no access to OriSOC: the case, the timeline, the
alerts with the rule as it was at that time, the searches, the events, who did what, the response actions with their
approvals, and the log sources that were silent in the period. Check it with:

```sh
unzip -d case-7 case-7.zip && cd case-7 && sha256sum -c SHA256SUMS
```

The sum of `SHA256SUMS` is in the audit log under `case.package`, so a changed list is noticed too. **Without names**
replaces accounts, people, computers and internal addresses by stand-ins. Read such a package before you give it away:
free text can hold names that OriSOC does not know. You need the rights to see cases and logs and to export.

## Assets and vulnerabilities

An alert on a payment server matters more than the same alert on a printer. For that, OriSOC has to
know your assets.

| Way | How |
|---|---|
| Found by itself | Hosts and addresses that appear in logs are added once an hour, with a guess of their kind |
| Import | Assets, Import: a CSV with a header line, or a JSON list |
| On a schedule | The input [Asset inventory (CMDB)](CONNECTOR_CATALOG.md#inputs) |
| By hand | Assets, New asset |

```csv
name,kind,environment,ip_addresses,os,owner,criticality,tags
erp01,server,it,10.0.1.20,Ubuntu 24.04,Finance IT,4,pci
plc-07,ot_controller,ot,10.20.0.7,,Plant 2,4,
```

- **Criticality** 1 to 4 is low, normal, high, critical, and changes the risk of every alert.
- **Groups** are rules, not lists: "all servers in 10.0.1.0/24 with the tag pci". New assets join by
  themselves.
- **Dependencies** say what an asset needs, for example ERP needs its database.
- **Vulnerabilities** come from the export of your scanner, with the columns `asset`, `cve`, `title`, `cvss`
  and `exploited`. OriSOC does not scan. Mark each one as open, accepted or fixed.
- **Changes** to an asset are kept with their author.

### Public lists of vulnerabilities

OriSOC compares the installed versions with the National Vulnerability Database and the list of vulnerabilities that
attackers use. Set the two addresses from `.env.example`, or read files on a server without the internet:

```sh
sudo orisoc cp nvdcve-2.0-2026.json.gz backend:/tmp/
sudo orisoc exec backend python -m app.cli.vulnerabilities /tmp/nvdcve-2.0-2026.json.gz
```

Only the lists are asked for. Nothing about your systems leaves. A match needs a product **and** a version, is marked
as not seen by a scanner, and says how sure it is and why:

| Case | Confidence |
|---|---|
| Maker, product and version fit | 80% |
| The maker is not known | 50% |
| A package of a Linux distribution, which may be repaired without a new number | 40 points less |

Matches below 50% are shown on the asset, and count neither for its risk nor in reports. What a scanner reported is
never changed. An update, or a record that was withdrawn, closes the match.

## Reports

| Report | For |
|---|---|
| Executive security report | Management: posture, trends, open incidents, in plain words |
| Threat detection report | The team: rules, techniques, hosts, users, response times |
| Compliance evidence report | Auditors: collection, retention, access, changes. It is evidence, and not a certificate for any standard. |
| Asset and vulnerability report | System owners |
| Investigation report | One case |

Each one is a PDF and a CSV. Schedules create them every day, week or month, and a message goes to the
notification webhook. OriSOC does not send email.
