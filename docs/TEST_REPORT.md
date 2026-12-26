# Test report

What was run for version 0.4.0, against what, and with which result. 26 December 2026, on one virtual machine with
2 CPU cores and 8 GB of memory.

- [Results](#results)
- [What was tested against what](#what-was-tested-against-what)
- [What was found and corrected](#what-was-found-and-corrected)
- [What was not tested](#what-was-not-tested)
- [Run it yourself](#run-it-yourself)

## Results

| Check | Result |
|---|---|
| Backend: unit and integration tests, with real databases and queues | 1,760 passed, 2 skipped (SQL Server and Oracle, no server available), 91% of the lines covered |
| Frontend: tests, types, lint, build | 48 passed, no findings |
| Detection rules | 315 rules, all 671 cases as expected, once in Python and once as queries in ClickHouse |
| Normalizer profiles | 103 profiles, all sample lines as expected |
| Types and lint of the backend | No findings in 138 files |
| Clean copy of the repository, built and started with Docker Compose | All services healthy |
| Smoke test through nginx, 62 checks | All passed |
| Demonstration of one incident in 14 steps | All passed |
| Backup and restore, encrypted | Works |
| Restore of a backup of Vigitara 0.3 | Works. Users, alerts, cases, assets and rules were there. |
| Ansible on Ubuntu 24.04: installation, second run, upgrade, upgrade that fails | Works. See [what was tested](ANSIBLE_DEPLOYMENT.md#what-was-tested). |
| Ansible on Ubuntu 22.04: move from Vigitara 0.3 | Works |
| Ansible playbooks, `ansible-lint` in the profile for production | No findings |
| Script for Windows event logs, with PowerShell on Linux | 10 checks passed |
| Known vulnerabilities: Python packages, npm packages, both images | None that has a fix. One exception is explained in the [pipeline](../.github/workflows/ci.yml). |
| Secrets in the repository and its history, with gitleaks | None |
| Mermaid diagrams | All 14 can be drawn |
| [Benchmark](BENCHMARK.md) | 8,600 events a second into one collector; 315 rules over 5 million events in 4 seconds |

## What was tested against what

| Area | Real | Simulated, or records from documentation |
|---|---|---|
| Syslog over UDP, TCP, TLS | rsyslog, Fluent Bit, test clients | |
| HTTPS, webhooks, event collector | Fluent Bit, Vector, test clients | Products that send webhooks |
| Flows, SNMP | net-snmp | NetFlow, IPFIX, sFlow and traps from packets that the tests build |
| Queues | Kafka 4.1, NATS 2 | |
| Databases | PostgreSQL 18, MariaDB 11.4, CockroachDB 23.1, Firebird 5, ClickHouse 26.8, SQLite | Dialects of SQL Server and Oracle |
| Files, FTP | A folder, an FTP server | |
| VMware | | VMware's simulator |
| Web APIs, 39 presets, TAXII, lists, CMDB, Elasticsearch | | Local servers that answer like the documentation |
| Formats | Linux, nginx, HAProxy, BIND, dnsmasq, Squid, MariaDB | All other products |
| Language models | llama.cpp with Qwen2.5 3B | OpenAI and Anthropic, with their errors, limits and timeouts |
| Threat intelligence | | OpenCTI with its published schema, VirusTotal |

**Detection:** every kind of rule, signatures, late and historical events, attack chains, groups of similar events, behavior
models and risk scores have tests with events in ClickHouse.

**Assistant:** each of its tools; every example question of the [user guide](ASSISTANT_GUIDE.md); facts without evidence are
removed; failure of a provider and fallback; the policy; replaced names; nobody gets data that the role does not allow; one
tenant cannot read another; and the code has no way from a model to a response action.

**Real local model:** it answered in the required form, and its text named existing evidence. One answer took one to three and
a half minutes on two processor cores. When the model had to choose the searches itself, its first plans could not be
used, and the fixed rules answered instead. Expect more from larger models, and test them with your own questions.

**Platform:** permissions of every role, separation of tenants in both databases and in the API, cases, reports, audit
records, restarts, and the state after a database was away.

## What was found and corrected

The last round of tests found these faults, which are corrected and have a test or a check now:

- An installation with Ansible failed, because the release did not hold the new folders `integrations` and `normalizers`.
- The move from Vigitara stopped at the service account with the same number, and at old settings that hold a number.
- `docker compose up --wait` could report a failure, because the container with the demo data ends.
- The assistant dropped "since Monday" and unknown names from a question without saying so.
- The API reference came out empty with the present version of FastAPI.

## What was not tested

- **Commercial products and clouds.** No account, license or device was available. That concerns most entries of the
  [vendor catalog](VENDOR_CATALOG.md), and each one says so.
- **Hosted language models**, and the quality of the answers of large models.
- **Windows, SQL Server, Oracle, MySQL, real network devices, NFS, data diodes.**
- **Physical and virtual machines** (Ansible ran in system containers), arm64, certificates from a public CA.
- **Weeks of use**, more than one collector at full load, many people at the same time, hundreds of gigabytes.
- **The pipeline on GitHub.** Its steps were run by hand.
- **A penetration test by somebody else.**

## Run it yourself

[CONTRIBUTING.md](../CONTRIBUTING.md) has the commands. With everything:

```sh
docker compose -f docker-compose.test.yml --profile inputs --profile databases up -d --wait
cd backend && TEST_INPUT_SERVERS=1 TEST_DATABASES=1 pytest --cov=app
```
