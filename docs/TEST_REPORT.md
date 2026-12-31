# Test report

What was run for version 0.5.0, against what, and with which result. 31 December 2026, on one virtual machine with
2 CPU cores and 8 GB of memory. **Conclusion: release candidate with pending validation.** Everything below ran in the project's own
environment. What needs yours is under [what was not tested](#what-was-not-tested).

- [Results](#results)
- [Scenarios](#scenarios)
- [What was tested against what](#what-was-tested-against-what)
- [What was found and corrected](#what-was-found-and-corrected)
- [What was not tested](#what-was-not-tested)
- [Results of version 0.4.0 that were not repeated](#results-of-version-040-that-were-not-repeated)
- [Run it yourself](#run-it-yourself)

## Results

| Check | Result |
|---|---|
| Backend: unit and integration tests, with real ClickHouse and PostgreSQL | 1,942 passed, 9 skipped (queues and other databases, see below) |
| The same tests of version 0.4.0 before the work began | 1,761 passed, 9 skipped |
| Frontend: tests, types, lint, build | 60 passed, no findings |
| Detection rules | 315 rules, all 671 cases as expected, in Python and as queries |
| Normalizers | 20 parsers and 103 profiles, all sample lines as expected |
| Types and lint of the backend, `ansible-lint` in the profile for production | No findings |
| Clean copy of the repository, both images built, started with Docker Compose | All services healthy, `scripts/verify.sh` and 59 checks of `scripts/smoke_test.py` pass |
| Demonstration of one incident in 14 steps | Passed |
| Every new page in a browser, wide and as on a phone | No errors. Three faults of layout were found and corrected. |
| Upgrade of a populated 0.4.0 with Compose | 26,312 events with the same checksum, 30 alerts, 1 case, 19 assets, all there. All checks pass. |
| The migration a second time | Nothing applied |
| Back to 0.4.0, and forward again | The same data each time, all checks pass |
| Upgrade with Ansible on Ubuntu 24.04 | 0.4.0 with a case and its events, `upgrade.yml`, again, `rollback.yml`, and forward: all data there, all checks pass. In a system container. |
| [Databases on two servers](HIGH_AVAILABILITY.md#what-was-measured) | Servers killed while writing: no event lost, none twice |
| Settings of Alertmanager with mail, webhook, heartbeat, and none | Accepted by `amtool` |
| Rules of Prometheus | Accepted by `promtool`, with tests |
| Secrets in the repository | None in the files and in 82 commits, with gitleaks |
| Known vulnerabilities in both images, high and critical, with a fix | None |
| First run of the pipeline on GitHub for this version | See the pull request |

## Scenarios

The acceptance scenarios of the request, and what stood at the other end.

| Scenario | Result | At the other end |
|---|---|---|
| Sign in through a provider, with a role from a group, and without a second account for the same person | Passed | A provider written for the tests, with real signatures |
| Provider down: only the emergency account gets in, and that is recorded | Passed | The same |
| Second factor: a code twice, a wrong clock, recovery codes, a lost phone | Passed | Codes compared with the examples of the standard |
| A hosted model gets no name, no secret and no free text, also as the fallback after a local one | Passed | A server that records what it was sent |
| A person who lost a right no longer sees the answer that used it | Passed | Real databases |
| Mail: accepted, refused, unclear, later, and not twice | Passed | A mail server written for the tests, with STARTTLS |
| The test event stops, and somebody hears of it although the messages are broken | Passed | Rules of Prometheus with invented figures. Alertmanager was not run to a real mailbox. |
| A source loses a field, and the rule that needs it is named | Passed | Real databases |
| An urgent rule finds an event within seconds, and once | Passed | Real databases |
| A rule change is compared, tried, approved by a second person, and taken back | Passed | Real databases |
| Sigma: what is not supported stays a candidate with the reason | Passed | Rules written for the tests. **No public collection was imported.** |
| Traps with SNMP version 3: wrong key, repeated packet, unknown user | Passed | `snmptrap` of net-snmp, and pysnmp |
| A service that asks for a client certificate, and a certificate that has ended | Passed | A TLS server of the tests |
| A public list of vulnerabilities: new, changed, withdrawn, without the internet | Passed | Records in the published format. **The services were not asked.** |
| Evidence package: complete, with checksums, and without names | Passed | `sha256sum -c` |
| One database server fails while events arrive | Passed | Two real ClickHouse and PostgreSQL servers in containers on one computer |

## What was tested against what

| Area | Real | Simulated, or records from documentation |
|---|---|---|
| Syslog over UDP, TCP, TLS | Test clients, earlier rsyslog and Fluent Bit | |
| HTTPS, webhooks, event collector | Test clients, earlier Fluent Bit and Vector | Products that send webhooks |
| Flows, SNMP | net-snmp | NetFlow, IPFIX, sFlow and older traps from packets that the tests build |
| Databases | ClickHouse 26.8, PostgreSQL 18, SQLite. In 0.4.0 also MariaDB, CockroachDB and Firebird. | Dialects of SQL Server and Oracle |
| Queues, FTP, VMware | In 0.4.0: Kafka 4.1, NATS 2, an FTP server | VMware's simulator |
| Web APIs, 39 presets, TAXII, lists, CMDB, Elasticsearch | | Local servers that answer like the documentation |
| Single sign-on, mail | | Servers written for the tests |
| Language models | In 0.4.0: llama.cpp with Qwen2.5 3B | OpenAI and Anthropic, with their errors, limits and timeouts |
| Threat intelligence | | OpenCTI with its published schema, VirusTotal, lists of vulnerabilities |

**The assistant and the 24 questions.** The fixed rules answer all 24 as expected. That measures the rules and the frame around
them. It says nothing about a large language model, because none was available.

## What was found and corrected

- A rule with alternatives in brackets would be read by version 0.4 in a wrong way. `prepare_rollback` turns such rules off first.
- In a cluster, a backup was saved under the name of a database server, so it would never have been cleaned up.
- In a cluster, ClickHouse stopped when it started before the keepers. It waits for them now.
- With Ansible, the new port for traps was open to every network, and an upgrade did not renew the firewall. Both are
  corrected, and an upgrade limits new ports before the start.
- The release that Ansible packs did not hold the files of the cluster.
- Lists of vulnerabilities with an unsure match raised the risk of an asset. They need at least 50% now.
- On a phone, the page Reports was wider than the screen. Long names of browsers pushed a button out of the page Account.

## What was not tested

- **Real identity providers and mail servers.**
- **Commercial products and clouds.** No account, license or device was available. That concerns most entries of the
  [vendor catalog](VENDOR_CATALOG.md), and each one says so.
- **Hosted language models**, and the quality of the answers of large models.
- **Windows, SQL Server, Oracle, MySQL, real network devices, NFS, data diodes.** Kerberos, ETW and HDFS are not built.
- **A cluster on several computers**, a network that breaks in the middle, and a computer that loses power.
- **Load.** The benchmark of 0.4.0 was not repeated, and no test ran for days or with hundreds of gigabytes.
- **The appliance** was not built again. The OVA that exists holds version 0.4.0.
- Physical and virtual machines, arm64, certificates from a public CA.
- **A penetration test by somebody else.**

## Results of version 0.4.0 that were not repeated

Kafka, NATS, FTP, VMware's simulator and the extra databases (their tests need more memory than was free), restore of a backup of
0.3, Ansible on Ubuntu 22.04, the script for Windows with PowerShell on Linux, the [benchmark](BENCHMARK.md), and the
[appliance](APPLIANCE_GUIDE.md). The code behind them was changed little or not at all.

## Run it yourself

[CONTRIBUTING.md](../CONTRIBUTING.md) has the commands. With everything:

```sh
docker compose -f docker-compose.test.yml --profile inputs --profile databases up -d --wait
cd backend && TEST_INPUT_SERVERS=1 TEST_DATABASES=1 pytest --cov=app
```
