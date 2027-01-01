# Release notes for OriSOC 0.7.0

**Release candidate with pending validation.** 1 January 2027. Everything below works in the project's own tests on one machine. It is
[not released for production](PRODUCTION_READINESS.md#the-decision-for-070), it is no certificate, and it makes nobody compliant.

![Board of an analyst](images/board-analyst.png)

## What is new

| For | New |
|---|---|
| Everybody | [Sky blue and white](#what-changes-by-itself) in the whole console. The dark theme stays. No barrier found by a program on 65 pages. |
| Analysts | [Boards of your own](ANALYST_GUIDE.md#boards-and-notebooks) with 14 kinds of widgets, sharing that gives no rights to data, and versions. [Searches over months](ANALYST_GUIDE.md#hunting). |
| Teams | [A visual editor for playbooks](PLAYBOOK_GUIDE.md), twelve ready ones, ways at the same time, loops, maintenance windows, checks in the logs, and starts by clock, case or a signed call |
| Managers | [168 reports for 20 kinds of readers](REPORTING_GUIDE.md), in English and Bengali, in seven formats from one snapshot, with review, approval, links and schedules. One [dictionary](METRIC_DICTIONARY.md) for all figures. |
| Compliance | [65 laws and standards as proposals](COMPLIANCE_GUIDE.md), 62 [controls](CONTROL_CATALOG.md) that are measured once for all of them, findings, exceptions, duties to authorities, restricted referrals |
| Auditors | [Audits from the plan to the end](AUDITOR_GUIDE.md), samples that anybody can draw again, a sealed audit log, and programs to check both without OriSOC |
| Engineers | [A guided way for new sources](LOG_SOURCE_ONBOARDING.md#with-the-guided-way), a [kit for parsers](PARSER_KIT.md), a [compatibility matrix](COMPATIBILITY_MATRIX.md) |
| Developers | [The contract of the API](api/README.md) with a check for breaks, a collection, three tested examples, and [MCP](MCP_GUIDE.md) in both directions |
| Administrators | 17 templates for roles, and an [access matrix](ACCESS_MATRIX.md) with the test for each limit |

## What stays as it was

The databases only get new tables and columns. Events, cases, rules, boards, controls and reports of 0.6 stay. Response actions are simulated. OriSOC works without a language model and without the internet. All addresses of the API
stay, and no answer lost a field: see [what is new in the API](api/COMPATIBILITY.md).

**Nothing new leaves OriSOC.** Measuring of controls, the MCP server, schedules, the copy of the audit log and every obligation are off or empty until somebody sets them up.

## What changes by itself

| | |
|---|---|
| **Look** | New browsers begin with sky blue and white. A browser that used OriSOC before keeps its colors, also when they were chosen automatically. Change them at the bottom of the menu. |
| **Boards** | Each board of 0.6 is there as a copy that belongs to its author, and as it was under **Search boards of 0.6**. Share the new one again. |
| **Names** | The old page **Reports** is now **Quick reports**. **Reporting** is the new one. |
| **Audit log** | It is sealed every few minutes. Records from before the upgrade are in the first seal as they are then. |
| **Repeated lines** | Ubuntu's rsyslog writes equal lines once, as "message repeated 2 times". Each one is now an event of its own, so a rule that counts failures counts all of them. Before, such lines were read as "other". Rules for guessed passwords can raise more alerts. |
| **Checks of containers** | They load much less, so a slow server is not called unhealthy |

## Upgrade and way back

[Upgrades](UPGRADING.md#from-06) has the commands. With filled demo data, the upgrade kept every event with the same checksum and all 337 rules, a second run changed nothing, 0.6.0 started again with the same data after `prepare_rollback`, and the next
upgrade too. The whole way of an analyst was tested again after that.

## Not built, or only in part

| | Why |
|---|---|
| **Approved obligations** | Nobody with the authority to decide has read them. Only 2 of 65 texts were read at their publisher, 11 in another source, and 52 not at all. [What waits for your legal people](COMPLIANCE_GUIDE.md#what-waits-for-your-legal-people) |
| Clauses of 37 instruments | Their text is licensed, or could not be read. Somebody enters them from the original. |
| 13 of 75 steps of audits, 10 of 168 reports | Their facts are not in OriSOC. [Each one](AUDIT_AND_REPORT_COVERAGE.md) says what is missing. |
| A library of policies, and a register of trainings | They stay in the systems of the bank, and are named as evidence |
| 800 rules, 200 normalizers, 300 tested products | 337, 126, and 29. Real samples are missing. Renamed copies would only look like more. |
| A connection to any commercial product, any provider of MCP, any bank system | No account, license or device was available |
| OAuth for MCP, a package for parsers, a picture of a playbook that can be dragged | Later, or never if nobody needs it |
| Automatic failover of PostgreSQL, a second site, shards, Kerberos, ETW, keys of a bank | As in [0.6.0](RELEASE_NOTES_0_6_0.md#not-built) |
| A new appliance and PDF guide | They still describe version 0.4.0 |

## Before you rely on it

An independent penetration test, a review of the privacy of your data, an audit by somebody outside, a load for days on your own hardware, and a check of the Bengali words by a native speaker. None of them was done.
