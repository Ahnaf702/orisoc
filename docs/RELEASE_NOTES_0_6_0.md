# Release notes for OriSOC 0.6.0

**Release candidate with pending validation.** 1 January 2027. Everything below works in the project's own tests on one machine. It is
[not released for production](PRODUCTION_READINESS.md#the-decision-for-060).

## What is new

| For | New |
|---|---|
| Payments | [Events of bank systems](BANKING_GUIDE.md) without card numbers and secrets, 22 rules, [complete days](BANKING_GUIDE.md#is-the-day-complete), [lists](BANKING_GUIDE.md#lists), [impossible travel](BANKING_GUIDE.md#impossible-travel) |
| Who may do what | [Rights for a time, reviews, limits, compartments, exports with a second person](ACCESS_AND_EVIDENCE_GUIDE.md), [LDAP, SAML and passkeys](ADMIN_GUIDE.md#a-company-directory-ldap) |
| Proof | [Holds, chain of custody, signed packages, archives](ACCESS_AND_EVIDENCE_GUIDE.md#holds), [tests of controls](COMPLIANCE_GUIDE.md#did-the-control-work), [SOC 2](COMPLIANCE_GUIDE.md#soc-2), [a file for the auditor](COMPLIANCE_GUIDE.md#a-file-for-the-auditor) |
| Language models | [Approval before anything is sent](AI_INTEGRATION_GUIDE.md#approve-a-hosted-model), budgets and limits, [eight workflows](ANALYST_GUIDE.md#drafts) |
| Analysts | [Boards and notebooks](ANALYST_GUIDE.md#boards-and-notebooks), [tasks, duty, handovers, tickets](ANALYST_GUIDE.md#work-together), [playbooks](ANALYST_GUIDE.md#playbooks) |
| Administrators | [Changed settings](ACCESS_AND_EVIDENCE_GUIDE.md#settings-that-changed), [check of real connections](ADMIN_GUIDE.md#check-real-connections), [use and forecast](ADMIN_GUIDE.md#use-and-service), [updates without the internet](UPGRADING.md#without-the-internet) |
| Everybody who wants to know | One [register](CAPABILITY_MATRIX.md) that says for each capability whether it is built, how far it was checked, and whether it is on |

## What stays as it was

ClickHouse holds the events and PostgreSQL the cases. The databases only get new tables and columns. Response actions are still simulated. One server is still the default. OriSOC works without a
language model and without the internet.

## What changes by itself

**Hosted language models get nothing until somebody approves each one.** Until then the fixed rules answer.

## Upgrade and way back

[Upgrades](UPGRADING.md#from-05) has the commands for both. With populated demo data, the upgrade kept every event and case, a second run changed nothing, 0.5.0 started again with the same data
after `prepare_rollback`, and the next upgrade too.

## Not built

These were asked for, and are not here. Each needs something that this project does not have, or is a piece of work of its own:

| | Why |
|---|---|
| Automatic failover of PostgreSQL with fencing | Wrong fencing destroys data. It needs three computers to build and to break. [Failover by a person](HIGH_AVAILABILITY.md) exists. |
| A second site, and shards of ClickHouse | The same |
| Kerberos, Windows ETW | A key distribution center, and a Windows computer |
| Keys in a key service or security module of a bank | The product and its manual |
| Streaming, and search with vectors | An answer is checked as a whole before anybody sees it. Knowledge is found with words. |
| 800 rules, 200 normalizers, 300 integrations | 337, 126, and the [catalog](VENDOR_CATALOG.md). Real samples are missing. Renamed copies would only look like more. |
| Load for days, a pilot, a penetration test | Time, a bank, and somebody independent |

## The long-term targets

| | Target | 0.5.0 | 0.6.0 |
|---|---|---|---|
| Detection rules | 800 | 315 | 337 |
| Normalizers | 200 | 123 | 126 |
