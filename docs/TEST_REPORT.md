# Test report

What was run for version 0.6.0, against what, and with which result. 1 January 2027, on one virtual machine with
2 CPU cores and 8 GB of memory. **Conclusion: release candidate with pending validation.** Everything below ran in the project's own
environment. What needs yours is under [what was not tested](#what-was-not-tested).

- [Results](#results)
- [The seven acceptance scenarios](#the-seven-acceptance-scenarios)
- [Skipped tests](#skipped-tests)
- [What was tested against what](#what-was-tested-against-what)
- [What was found and corrected](#what-was-found-and-corrected)
- [What was not tested](#what-was-not-tested)
- [Results of earlier versions that were not repeated](#results-of-earlier-versions-that-were-not-repeated)
- [Run it yourself](#run-it-yourself)

## Results

| Check | 0.5.0 | 0.6.0 |
|---|---|---|
| Backend: unit and integration tests, with real ClickHouse and PostgreSQL | 1,942 passed, 9 skipped | 2,162 passed, 9 skipped |
| Coverage of the backend | 91 % | 91 % |
| Frontend: tests | 60 passed | 73 passed |
| Types, lint and build of both | No findings | No findings |
| Detection rules, in Python and as queries | 315 rules, 671 cases | 337 rules, 725 cases |
| Normalizers | 20 parsers, 103 profiles | 23 parsers, 103 profiles |
| Register of capabilities | | 253 entries, no problem found |
| Started with Docker Compose | All healthy | All healthy, `scripts/smoke_test.py` passes |
| `scripts/demo_incident.py`, 14 steps | Passed | Passed on 0.5.0 before the upgrade |
| `scripts/bank_example.py`, 8 parts | | Passed |
| Every new page in a browser, wide and as on a phone | | No errors, nothing wider than the screen |
| Secrets in the files and in the history, with gitleaks | None | None |
| `ansible-lint` | No findings | No findings |

**Upgrade with Compose.** A populated 0.5.0 with 26,488 events, a case, 18 assets and a hosted model:

| Step | Result |
|---|---|
| To 0.6.0 | The same number of events with the same checksum, and the same cases, notes, assets and actions. The hosted model waits for an approval. |
| The migration a second time | Nothing applied |
| `prepare_rollback`, back to 0.5.0 | The same data. All checks of 0.5.0 pass, no error in its logs. The case in a compartment is not visible, and new cases get free numbers. |
| Forward again | The same data. All 337 rules are back, and the hold is intact. |
| Backup, events deleted from the log, restore | The hold kept its events, and both are there after the restore |

**Upgrade with Ansible**, on a new Ubuntu 24.04 system container with 505 events:

| Step | Result |
|---|---|
| Install 0.5.0, then `upgrade.yml` | Passed, the same events with the same checksum. `acceptance.yml` passes with a new alert and a new case. |
| `rollback.yml` | 0.5.0 runs with the same data, and its checks pass |
| `upgrade.yml` with a check that was made to fail | 0.5.0 runs again by itself, with the same data, and its checks pass |

**Cluster on one computer**, with [the test](HIGH_AVAILABILITY.md#what-was-measured) that kills one server after the other: 29,500 events
accepted, and each ClickHouse server has all of them once. After PostgreSQL was killed, cases were stored again 2.8 seconds after
the decision of a person. **One of 387 accepted cases was lost**, the last before the crash, because the copy follows without
delaying the first server.

## The seven acceptance scenarios

| Scenario | Result | How |
|---|---|---|
| 1. A change of rights before an unusual approval. An approved exception and the same numbers in a second tenant change nothing. | Passed | Two real tenants. The evidence of the alert names who entered and who approved. |
| 2. A hosted model gets stand-ins only. A hidden instruction and an invented reference do nothing. Access that is taken back counts at once. | Passed | A program that records what it was sent |
| 3. Rate limit, invalid answer, timeout, expired key, no budget | Passed | The same. In each case a rule raised its alert, a draft was written by the fixed rules, and a case was opened. |
| 4. A mandatory field is lost while the volume stays | Passed | The owner gets one message with the rules that need it, and one when it is back |
| 5. The same batch and the same callback twice | Passed | No event, alert, ticket or action twice. Two payments of the same amount stay two. |
| 6. A hold, the normal retention, a restore, a signed package, an auditor | Passed | The events were deleted by hand instead of waiting 90 days. A changed file fails the check. |
| 7. A collector, a database node and a site fail | **Partly** | A collector keeps its events on disk and cleans them first. Of 29,500 events, none was lost or came twice. Of 387 cases, one was lost when PostgreSQL was killed. A site was not tested: there is no second one. |

## Skipped tests

Nine. Seven need servers that were not started: Kafka, NATS, FTP, MariaDB, CockroachDB, Firebird and VMware's simulator. They run on GitHub
for each pull request. Two need SQL Server and Oracle, and never ran.

## What was tested against what

| Area | Real | Simulated, or records from documentation |
|---|---|---|
| Syslog over UDP, TCP, TLS | Test clients, earlier rsyslog and Fluent Bit | |
| HTTPS, webhooks, event collector | Test clients, earlier Fluent Bit and Vector | Products that send webhooks |
| Flows, SNMP | net-snmp | NetFlow, IPFIX, sFlow and older traps from packets that the tests build |
| Databases | ClickHouse 26.8, PostgreSQL 18, SQLite. In 0.4.0 also MariaDB, CockroachDB and Firebird. | Dialects of SQL Server and Oracle |
| Queues, FTP, VMware | In 0.4.0: Kafka 4.1, NATS 2, an FTP server | VMware's simulator |
| Web APIs, 39 presets, TAXII, lists, CMDB, Elasticsearch | | Local servers that answer like the documentation |
| Single sign-on with OpenID Connect and SAML, passkeys, mail | | Programs written for the tests, with real signatures |
| Directory | OpenLDAP | Active Directory |
| Object storage with a lock | SeaweedFS | Cloud storage |
| HDFS, Jira, ServiceNow, Fleet | | Servers that answer like the documentation |
| Payment systems | | Invented records in our format, card messages and ISO 20022 |
| Language models | In 0.4.0: llama.cpp with Qwen2.5 3B | OpenAI and Anthropic, with their errors, limits and timeouts |
| Threat intelligence | | OpenCTI with its published schema, VirusTotal, lists of vulnerabilities |

**The assistant and the 24 questions.** The fixed rules answer all 24 as expected. That measures the rules and the frame around
them. It says nothing about a large language model, because none was available.

## What was found and corrected

- **Version 0.5.0 could not start its detection or its assistant after a way back**, because of new columns and rules that it did not understand. The columns moved to a table of
  their own, and `prepare_rollback` covers every kind of rule.
- Rules of the library did not return after the next upgrade. They do now.
- Records of one batch counted as out of order, because they all arrived in the same moment.
- Changing a control in the console would have deleted its goal and risk.
- Saving the sign-in policy in the console would have turned the directory and SAML off.
- Payment records that waited on the disk of a collector were not cleaned yet. They are cleaned before they wait.
- **Ansible started the earlier version after a failed upgrade without preparing the data**, so rules of 0.6 would have stopped the
  detection of 0.5. `upgrade.yml` and `rollback.yml` prepare it now.
- A test failed from 1 January on, because dates of the last year are written with the year.
- Somebody who needs a second person for an export had no way to see whether it was approved.

## What was not tested

- **Any system of a bank**: core banking, switch, ATM, card processing, security module.
- **Commercial products, clouds and identity providers**, Active Directory, and real mail servers. No account, license or device was available. That concerns most entries of the
  [vendor catalog](VENDOR_CATALOG.md), and each one says so.
- **Jira, ServiceNow, Fleet, HDFS**: only programs that answer like their documentation.
- **Large language models**, hosted or local. See the [evaluation report](AI_EVALUATION_REPORT.md).
- **Windows, SQL Server, Oracle, MySQL, real network devices, NFS, data diodes.** Kerberos and ETW are not built.
- **A cluster on several computers**, a network that breaks in the middle, a second site.
- **Load.** No test ran for days, and none at double the planned rate.
- **The appliance and the PDF guide** were not built again. They describe version 0.4.0.
- Physical machines, arm64, certificates from a public CA.
- **A penetration test by somebody else**, and an audit by an examiner.

## Results of earlier versions that were not repeated

Kafka, NATS, FTP, VMware's simulator and the extra databases (their tests need more memory than was free), restore of a backup of
0.3, Ansible on Ubuntu 22.04, the script for Windows with PowerShell on Linux, the [benchmark](BENCHMARK.md), and the
[appliance](APPLIANCE_GUIDE.md). The code behind them was changed little or not at all.

## Run it yourself

[CONTRIBUTING.md](../CONTRIBUTING.md) has the commands. With everything:

```sh
docker compose -f docker-compose.test.yml --profile inputs --profile databases --profile outside up -d --wait
cd backend && TEST_INPUT_SERVERS=1 TEST_DATABASES=1 pytest --cov=app
```
