# SOC 2: register of controls and evidence

**State on 1 January 2027: nothing is assessed.** No organization, period, owner or examiner exists for this register. It says which technical evidence OriSOC
can produce, and what has to come from somebody else. Work with it under [Assurance](COMPLIANCE_GUIDE.md#soc-2): the same 34 controls are there, with owners, tests and dates.

The numbers belong to the Trust Services Criteria of 2017 with the points of focus of 2022. The titles are ours. Buy the text from its publisher.

## The boundary that an organization has to write down

| Part | OriSOC can contribute | You |
|---|---|---|
| Service and promises to customers | [Service levels](INCIDENT_RESPONSE_GUIDE.md#times-and-service-levels) and their figures | Contracts, and what you promise |
| Infrastructure and software | [Bill of materials](UPGRADING.md#without-the-internet), [changed settings](ACCESS_AND_EVIDENCE_GUIDE.md#settings-that-changed), health | Servers, network, buildings |
| People | Accounts, rights, reviews | Roles, hiring, training |
| Procedures | Playbooks, runbooks, tasks with times | Policies, and that people follow them |
| Data | Sources, retention, holds, exports, what goes to language models | Which classes of data, and where they may be |
| Companies | Register of companies | Contracts, their audit reports, a plan for an exit |
| What customers have to do | | Written down for them |

**Scope.** Security is always part of an examination. Availability, confidentiality and processing integrity have starts here. Privacy has none: OriSOC is no system for the requests and consents of people.

## The controls

"Items" are what a sample is drawn from. Evidence that is missing stays missing: OriSOC never fills it in.

| Control | About | Evidence from OriSOC | Items | From you |
|---|---|---|---|---|
| CC1.3 | Roles and duties are written down | Roles and their rights | Changes of roles | Organization chart, job descriptions |
| CC1.4 | People have the knowledge | | | Training, hiring |
| CC2.1 | Information for controls is complete | Health of sources, complete days, lost fields | Days of payment sources | |
| CC2.2 | People know what to do | Approved runbooks | | Policy, instruction, confirmation |
| CC2.3 | Others learn what concerns them | | | Notices to customers, contact for reports |
| CC3.2 | Risks are found and judged | Vulnerabilities, risk of assets | | Assessment of risks with owners |
| CC3.3 | Fraud is part of it | Payment rules and their alerts | | Assessment of fraud |
| CC3.4 | Changes that matter are noticed | Changed settings | Changes of settings | Review of the organization |
| CC4.1 | Somebody checks the controls | Tests of controls, reviews | | Plan of the checks |
| CC4.2 | Weak points are repaired in time | Exceptions with a repair and a date | | Report to management |
| CC5.2 | Controls over technology fit | Rules, coverage | Changes of rules | Decision about the controls |
| CC5.3 | Policies are carried out | Playbooks and their runs | Runs of playbooks | The policies |
| CC6.1 | Only known people and programs | Sign-in policy, tokens with owners | Sign-ins, tokens | The same for your other systems |
| CC6.2 | Accounts after an approval | Accounts, reviews | Accounts made, decisions of reviews | Who approved a new colleague |
| CC6.3 | Few rights, separated duties | Rights for a time, linked accounts, limits | Rights for a time, changes of accounts | Who may not do what together |
| CC6.6 | Access from outside is protected | Logs of firewall and VPN, rules | | Network plan, settings of the firewall |
| CC6.7 | Data that moves is protected | Approved exports, requests to models | Approved exports, approvals of models | Encryption elsewhere |
| CC6.8 | Harmful software is kept out | Alerts of endpoint products | | The endpoint product itself |
| CC7.1 | New weak points are found | Vulnerabilities, changed settings | Changes of settings | Scans, and who decides |
| CC7.2 | Systems are watched | Rules, coverage, test event, silence of sources | | That somebody looks |
| CC7.3 | Events are judged | Alerts with status and reason | Closed cases | |
| CC7.4 | Incidents are answered | Cases, actions, service levels | Closed cases, live actions | Plan for incidents, exercises |
| CC7.5 | Recovery from incidents | Steps of a case, lessons | Closed cases | Recovery of your systems |
| CC8.1 | Changes are approved and tested | Proposals, playbooks, approvals of a second person | Changes of rules and settings | Changes of your servers and programs |
| CC9.1 | Interruptions are planned for | | | Plan for emergencies, insurance |
| CC9.2 | Companies are looked after | Register of companies | | Contracts, reports |
| A1.1 | There is enough capacity | Forecast of the disks, load | | Plan |
| A1.2 | Backups and replacement fit | Backups, health of a cluster | | Power, buildings, second site |
| A1.3 | The recovery is tested | | | Report of a restore with its time. OriSOC does not record one. |
| C1.1 | Confidential information is protected | Limits, compartments, hidden fields | | Classes of data |
| C1.2 | It is destroyed in time | Retention, holds as exceptions | | Your other systems, backups |
| PI1.2 | Input is complete | Complete days, explained differences | Days of payment sources | |
| PI1.3 | Processing finds failures | Unread lines, late rules, test event | | |
| PI1.5 | Stored items stay right | Signatures, checks of holds | | |

## Before a period begins

1. Agree with the examiner on the service, the criteria and the period.
2. Give each control an owner, a goal and a frequency.
3. Turn on what the evidence needs: reviews, the [comparison of settings](ACCESS_AND_EVIDENCE_GUIDE.md#settings-that-changed), a [retention](CONFIGURATION.md) of the log that is longer than the period.
4. Test the design of each control once.
5. Forward the audit log to a system that administrators of OriSOC cannot change.

What was not recorded cannot be made up for later. An empty month stays an empty month in the file for the auditor.
