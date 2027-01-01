# Test report

What was run for version 0.7.0, against what, and with which result. 1 January 2027, on one virtual machine with
2 CPU cores and 8 GB of memory. **Conclusion: release candidate with pending validation.** Everything below ran in the project's own
environment. What needs yours is under [what was not tested](#what-was-not-tested). Automated tests say nothing about a certification, an approval by an authority, or fitness for production.

- [Results](#results)
- [Upgrade and way back](#upgrade-and-way-back)
- [The whole way](#the-whole-way)
- [The nine demonstrations](#the-nine-demonstrations)
- [Reports while events arrive](#reports-while-events-arrive)
- [Cluster on one computer](#cluster-on-one-computer)
- [Skipped tests](#skipped-tests)
- [What was tested against what](#what-was-tested-against-what)
- [What was found and corrected](#what-was-found-and-corrected)
- [What was not tested](#what-was-not-tested)
- [Results of earlier versions that were not repeated](#results-of-earlier-versions-that-were-not-repeated)
- [Run it yourself](#run-it-yourself)

## Results

| Check | 0.6.0 | 0.7.0 |
|---|---|---|
| Backend: unit and integration tests, with real ClickHouse and PostgreSQL | 2,162 passed, 9 skipped | 2,568 passed, 10 skipped |
| Coverage of the backend | 91 % | 90 % |
| Frontend: tests | 73 passed | 100 passed |
| Types, lint and build of both | No findings | No findings |
| Detection rules, in Python and as queries | 337 rules, 725 cases | 337 rules, 725 cases |
| Register of capabilities | 253 entries | 303 entries, no problem found |
| Contract of the API compared with 0.6.0 | | Nothing that could break a program |
| Started with Docker Compose from a clean copy | All healthy | All healthy. `smoke_test.py`, `demo_incident.py`, `bank_example.py`, `governance_example.py` and `release_gate.py` pass. |
| Every list, metric and report on filled demo data | | 131 lists, 45 metrics, 188 reports: no error. What had no data said so. |
| Pages checked by a program for barriers (axe, WCAG 2.2 AA) | | 65 pictures with 0 barriers. 70 pages in both themes without a contrast problem. |
| `ansible-lint` | No findings | No findings |
| Secrets in the files and in the history, with gitleaks | None | None in 149 versions |

A program finds only a part of all barriers. Nobody tested with a screen reader.

## Upgrade and way back

**With Compose**, a filled 0.6.0 with 26,515 events:

| Step | Result |
|---|---|
| To 0.7.0 | The same events with the same checksum, 337 rules, the same cases. Boards are there as copies. |
| The migration a second time | Nothing applied |
| `prepare_rollback`, back to 0.6.0 | The same checksum. Its checks pass, no error in its logs. |
| Forward again | The same checksum. Afterwards [the whole way](#the-whole-way) passed again. |

**With Ansible**, on a new system container with Ubuntu 24.04:

| Step | Result |
|---|---|
| `preflight.yml` and installation of 0.6.0 | "Everything works", no failed step |
| `upgrade.yml` to 0.7.0, then `acceptance.yml` | The same events with the same checksum, and the same cases. All steps passed. |
| The same installation again | `changed=0` |
| [The path for beginners](GETTING_STARTED.md): second factor, rsyslog of another system, sample, first event, alert, case, playbook put into use by a second person, simulated actions, report approved by a second person, signed file checked | Passed, by the API |
| `orisoc backup`, `restore --check`, a case made afterwards, `restore` | Complete. Without typing the word, nothing is changed. |
| `rollback.yml` to 0.6.0 | The same checksum and cases, no error in its logs. The playbook with new steps is out of use and named. |
| `upgrade.yml` again | The same checksum and cases. The final report is still there. |

## The whole way

`scripts/release_gate.py` ran against a stack that had been upgraded, taken back and upgraded again, and passed:

- A VPN that nobody knew sends by HTTPS after its sample was looked at. A Linux server sends by syslog. The same address fails at one and gets in at the other.
- Both become one case with evidence. The same events twice, and events that come late, change no count.
- A program asks OriSOC by MCP how often the address was seen, and the summary of the case names its events. Asking an outside server is in `test_mcp.py`.
- A board is shared with a person who has fewer rights. That person sees no data of the sharer, and nothing after the sharing ended.
- A playbook runs simulated. Its author cannot put it into use, and an answer counts once. That a restart repeats no action is in `test_playbook_engine.py`.
- The same account name in a second tenant sees nothing of all this.
- A signed report is checked outside of OriSOC, and a changed copy fails.

## The nine demonstrations

| | Result | Test |
|---|---|---|
| 1. A branch loses a field while the volume stays | Passed: coverage falls, one finding, and the reports name the gap | `test_release_gates.py`, `test_operations.py` |
| 2. One check for several laws, a stricter number only where it applies, old evidence, an exception | Passed | `test_compliance.py` |
| 3. A sample and its report again after everything changed. A correction is a new revision. | Passed | `test_compliance.py`, `test_reporting.py` |
| 4. Somebody loses a right after a report was planned | Passed: preview, link, download and sentences give nothing any more | `test_reporting.py` |
| 5. A hold, a changed export, and an audit log that stops | Passed: the receiver reports by itself | `test_holds.py`, `test_compliance.py` |
| 6. One person enters and approves a payment | Passed: a restricted referral, a duty whose time passes, and nothing is sent | `test_compliance.py`, `test_banking.py` |
| 7. A model invents a source and a total | Passed, with a simulated model. Without a model the report is the same. | `test_reporting.py` |
| 8. Midnight, shifts, double events, a changed clock, missing times, nothing at all, cases that were opened again | Passed, with known sums | `test_reporting.py` |
| 9. Reports while events arrive, backup, migration, way back | Passed with the figures below, for **this small machine** | `benchmarks/reporting.py` |

## Reports while events arrive

Batches of 500 events over HTTPS, and whole report packs made at the same time, for 40 to 60 seconds each:

| | Events alone | Reports alone | Planned load | Peak |
|---|---|---|---|---|
| Events asked for, a second | 1,000 | 0 | 1,000 | 5,000 |
| **Events taken, a second** | 1,000 | | 842 | 1,061 |
| Events lost or refused | 0 | | 0 | 0 |
| Answer to a batch, median and 95 of 100 | 0.30 s, 0.47 s | | 0.53 s, 0.94 s | 1.2 s, 2.2 s |
| Until the last event can be searched | 0.24 s, 0.57 s | 0.32 s, 0.61 s | 0.50 s, 0.73 s | 1.6 s, 2.1 s |
| Reports at once | 0 | 4 | 4 | 8 |
| Time for a report | | 1.3 s, 3.8 s | 2.5 s, 8.5 s | 7.0 s, 45 s |
| Reports that failed | | 0 | 0 | 0 |
| From an event to its alert, by a rule that runs each minute | 24 s | 51 s | 58 s | 56 s |

**Reading it.** Two processors hold databases, service, rules and reports, and the program that sends the events. At the planned load with four reports at once, the machine is full: it takes 842 events a second instead of 1,000, and the sender
waits. Nothing is lost, and alerts stay within a minute, because that is how often this rule runs. At the peak, one report in twenty takes 45 seconds. **Size a real server with your own rate, and put large reports outside of the busy hours.**

Raw figures: [benchmark-reporting-results.json](benchmark-reporting-results.json).

## Cluster on one computer

[The test](HIGH_AVAILABILITY.md#what-was-measured) kills one server after the other: 28,700 events accepted, and each ClickHouse server has all of them once. After PostgreSQL was killed, cases were stored again 2.8 seconds after the
decision of a person, and all 400 were there. In the same test of 0.6.0, one of 387 was lost, so **do not count on none**.

## Skipped tests

Ten in the full run with coverage, because their servers or Node were not there. Six passed afterwards in a run of their own, with Kafka, NATS, MariaDB,
CockroachDB, Firebird and VMware's simulator. The JavaScript example passed in an earlier full run with Node. The one with net-snmp cannot be built in our environment. It runs on GitHub with each pull request. Two
need SQL Server and Oracle, and never ran.

## What was tested against what

| Area | Real | Simulated, or records from documentation |
|---|---|---|
| Syslog over UDP, TCP, TLS | Test clients, earlier rsyslog and Fluent Bit | |
| HTTPS, webhooks, event collector | Test clients, earlier Fluent Bit and Vector | Products that send webhooks |
| Flows, SNMP | net-snmp | NetFlow, IPFIX, sFlow and older traps from packets that the tests build |
| Databases | ClickHouse 26.8, PostgreSQL 18, SQLite, MariaDB, CockroachDB, Firebird | Dialects of SQL Server and Oracle |
| Queues, FTP, VMware | Kafka 4.1, NATS 2, an FTP server | VMware's simulator |
| Web APIs, 39 presets, TAXII, lists, CMDB, Elasticsearch | | Local servers that answer like the documentation |
| Single sign-on with OpenID Connect and SAML, passkeys, mail | | Programs written for the tests, with real signatures |
| Directory | OpenLDAP | Active Directory |
| Object storage with a lock | SeaweedFS | Cloud storage |
| HDFS, Jira, ServiceNow, Fleet | | Servers that answer like the documentation |
| Payment systems | | Invented records in our format, card messages and ISO 20022 |
| MCP | The official Python library, as client and as server | Every provider of threat intelligence |
| Receiver for the audit log | Our own program on the same machine | A computer of somebody else |
| Live response from playbooks | | Every receiver |
| Language models | In 0.4.0: llama.cpp with Qwen2.5 3B | OpenAI and Anthropic, with their errors, limits and timeouts |
| Threat intelligence | | OpenCTI with its published schema, VirusTotal, lists of vulnerabilities |

**The assistant and the 24 questions.** The fixed rules answer all 24 as expected. That measures the rules and the frame around
them. It says nothing about a large language model, because none was available.

## What was found and corrected

- **Repeated lines of Ubuntu's rsyslog were not seen by rules.** "message repeated 2 times" is now that many events.
- **Tables of a PDF were blue below a chart**, and words in narrow columns broke. Found by looking at the pages.
- A release candidate of this version copied boards of 0.6 in a form that it could not open.
- A source of a test that nobody expected made the whole report of controls fail.
- **A container could be called unhealthy on a busy server**, because its check loaded the whole service and took longer than the time for the check.
- Controls that could not be measured during a restart stayed "not known" for a day. They are tried again after 15 minutes.
- Rules that lack a field were shown as raw data under New sources, and a proposal showed the whole logic of a rule instead of what changes.
- Days of long searches began at the hour of the question and not at midnight.
- The benchmark used addresses that could belong to an older alert, and then waited for a new one in vain.
- The guide for administrators still said that there is no second factor.

## What was not tested

- **Any system of a bank**: core banking, switch, ATM, card processing, security module.
- **Commercial products, clouds and identity providers**, Active Directory, and real mail servers. No account, license or device was available. That concerns most entries of the
  [vendor catalog](VENDOR_CATALOG.md), and each one says so.
- **Any provider of threat intelligence over MCP**, and libraries made from the contract of the API.
- **Jira, ServiceNow, Fleet, HDFS**: only programs that answer like their documentation.
- **Large language models**, hosted or local. See the [evaluation report](AI_EVALUATION_REPORT.md).
- **Windows, SQL Server, Oracle, MySQL, real network devices, NFS, data diodes.** Kerberos and ETW are not built.
- **A cluster on several computers**, a network that breaks in the middle, a second site.
- **Load.** No test ran for days, and none at double the planned rate. 5,000 events a second were asked for on this machine and not reached.
- **The independent receiver** on a computer of somebody else.
- **The words in Bengali** by a native speaker, and the console with a screen reader.
- **The appliance and the PDF guide** were not built again. They describe version 0.4.0.
- Physical machines, arm64, certificates from a public CA.
- **A penetration test by somebody else, an audit by an examiner, and a legal review of the obligations.**

## Results of earlier versions that were not repeated

An upgrade with Ansible that fails and goes back by itself (0.6.0), Ansible on Ubuntu 22.04, the large [benchmark](BENCHMARK.md), the local model, and the
[appliance](APPLIANCE_GUIDE.md).

## Run it yourself

[CONTRIBUTING.md](../CONTRIBUTING.md) has the commands. With everything:

```sh
docker compose -f docker-compose.test.yml --profile inputs --profile databases --profile outside up -d --wait
cd backend && TEST_INPUT_SERVERS=1 TEST_DATABASES=1 pytest --cov=app
```
