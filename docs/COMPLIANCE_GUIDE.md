# Compliance guide

OriSOC can show what stands behind a control: which log sources, rules and searches, how they did in a period, and what
is missing. **It never says that you comply.** An auditor does, or the authority.

- [Begin: what applies to us](#begin-what-applies-to-us)
- [What waits for your legal people](#what-waits-for-your-legal-people)
- [Controls](#controls)
- [Findings](#findings)
- [Exceptions](#exceptions)
- [Duties to authorities](#duties-to-authorities)
- [Referrals](#referrals)
- [Audits](AUDITOR_GUIDE.md) and [reports](REPORTING_GUIDE.md) have guides of their own
- [Your own framework by hand](#your-own-framework-by-hand), [tests of controls](#did-the-control-work), [SOC 2](#soc-2), [a file for the auditor](#a-file-for-the-auditor)
- [Limits](#limits)

![Where we are](images/compliance.png)

## Begin: what applies to us

**Compliance → Obligations** lists 65 laws, guidelines, contracts and standards in 11 packs, with 204 clauses that name controls. Banking in Bangladesh comes first. Those of other countries are hidden until you ask for them.

**All of it is a proposal.** Nothing counts before two of your people decided:

1. **About our organization**: countries, licenses, products, payment channels, where data are kept, what is outsourced, contracts. It decides which packs are worth a look.
2. Open an instrument. Read the **original text** at its publisher. OriSOC describes each clause in our own words, and some sources could not be read:

   | Mark | Means |
   |---|---|
   | checked at its publisher | We read the publication on the day that stands there |
   | checked in part | Other pages report it |
   | not checked | From general knowledge. Compare it with the present edition first. |

3. Say whether it applies, why, for which services and log sources, who owns it, and when somebody looks again. Correct numbers of a clause, leave clauses out, or add your own.
4. **Another person** approves it. For an instrument that we did not read at its publisher, that person has to note what was read.

Each version stays. An audit of last year is judged by the obligations of last year.

**When two obligations ask for different numbers**, such as 90 and 365 days, both stand under **Where we are**. OriSOC takes neither the longer nor the shorter by itself. Your people decide for which systems each one is right.

## What waits for your legal people

No program can answer these. Each is open in every new installation:

| Decision | Why it is not ours |
|---|---|
| Which of the instruments apply to your license, services and contracts | It depends on your bank |
| Whether the text is the one in force. For the Cybersecurity Framework of Bangladesh Bank there was news in December 2026 of a new circular. | Only 2 of 65 were read at their publisher |
| How long each kind of log is kept | Laws on records, on privacy and on money laundering can ask for opposite things |
| What starts the clock for a message to an authority, and how long it runs | A wrong number is worse than none |
| Which privacy law is in force, and what it says about transfers to other countries | The state of new laws changes |
| Who may see referrals about people | Labor law and secrecy |
| Whether a hosted language model may get anything at all | Secrecy of banking |

## Controls

![Controls](images/controls.png)

There are 62 controls. **One control serves many clauses and is measured once.** 44 are measured by OriSOC, and for 18 a person enters what was found. **Measure by itself** is off at first.

| State | Means |
|---|---|
| Passed | Measured, fresh, and the target is reached |
| In part | It works, and something that belongs to it is missing |
| Failed | Measured, and not reached |
| Not known | There were no data, or the check could not run |
| Too old | It passed once, and nobody looked again in time |
| Nobody tested it | It needs a person |
| Does not apply | Two people decided so, with a reason |

**Only "passed" counts as passed.** The share is passed controls of all that apply, so unknown and old ones lower it. Critical controls that did not pass stand beside the share, because a good share can hide them.

Open a control for its purpose, what is counted, how it is tested, what did not pass, and every earlier result. **Owner and target** sets who answers for it. A part of your systems, such as the payment systems, can be measured on its own.

*Example.* LOG-01 to LOG-07 together are "central logging": every source sends, its records have the fields, its clock is right, gaps were found, days are kept as asked, archives were read again, and people looked at the alerts.
A source that sends empty records fails LOG-02. A setting for an archive proves nothing: LOG-06 wants a restore.

## Findings

A failed control opens one finding. While it is open, later failures of the same control and scope go into its history and do not open another one. It has a severity, an owner, a date, cause, harm, the answer of the management, the repair, and the risk that stays.
Late findings are told to their owner.

**Somebody who did not repair it tests it** and closes it. It can be opened again, and nothing of its history goes away.

## Exceptions

A control cannot pass now, and the management accepts that: **Ask for an exception** with the reason, the risk, what is done instead, and an end. Somebody else accepts it.

**The control stays failed.** The exception stands beside it, in every report, and ends by itself.

## Duties to authorities

![A duty](images/duties.png)

When a new case fits an obligation that your people approved **with a time**, OriSOC opens a duty and counts.

1. Somebody decides whether a message is needed, and why. "No" is an answer too, and is kept.
2. Somebody writes the text. Another person approves it.
3. **A person sends it**, by the way that the authority wants. OriSOC has no button for that, and no connection to any authority.
4. Enter the number of the receipt and the time.

When the time is over without a receipt, the duty is shown as missed, and those who answer for it get a message. Corrections, later stages and the history stay with it.

## Referrals

**Refer something** passes facts about fraud, money laundering, privacy or personnel to those who may look into it. Whoever refers does not see what others referred, and administrators do not either. Only people with the right `restricted:read` do, and no built-in role has it.

Write facts and no accusation. OriSOC decides nothing about people, and files no report to a financial intelligence unit.

## Your own framework by hand

The pages above are the way from version 0.7 on. This older way stays for lists of your own, and for SOC 2.

1. **Quick reports → Controls**, then **Add a start for** PCI DSS 4.0.1, ISO/IEC 27001:2022, NIST CSF 2.0 or [SOC 2](#soc-2). The first
   three add 7, 8 and 6 controls that are about logging and monitoring. They are a start and not the framework. Add others, and your own
   internal ones, with **Add control**.
2. Open a number and choose **Change**. Name the log sources, the rules and the searches that stand behind it, an owner,
   exceptions, and how often it is reviewed.
3. Open it again. The page shows the state for a period.

The titles are in our own words. The text of a framework belongs to its publisher: buy or download it there, and compare
the numbers with your edition.

| State | Meaning |
|---|---|
| Nothing assigned yet | Nobody has said what stands behind it |
| Evidence is missing | A source sent nothing or is silent, or a rule is off, fails or gets no data. The page names each. |
| Evidence, not reviewed | Everything that is named works. Nobody has looked yet. |
| Reviewed | A person with the right "reports: write" confirmed it within the review time. A change takes this back. |
| Out of scope | Somebody decided so |

A search that finds nothing is mentioned and does not count as missing: no locked accounts can be good news.

## Did the control work?

Evidence says that something is there. A test says whether it worked. **Assurance** shows each control of a period, its tests, and what is missing.

1. Open a control and choose **Start a test**.
2. **The design**: could this control reach its goal? Somebody answers and writes down why.
3. **The operation**: choose what happened in the period, for example "changes of rules" or "rights for a time". OriSOC collects *every* item, and
   draws a sample by chance. The start number is written down, so anybody can draw the same sample again.
4. Look at each item: in order, or an exception with a note.
5. An exception needs what repairs it, and until when. A later test names the earlier one.
6. Another person reviews the test.

When nothing happened in the period, the result is "nothing to test". **It is never a pass.** A control counts as tested only with an owner, a goal, and both
tests without an open exception.

There are 15 kinds of items: accounts that were made and changed, roles, rights for a time, decisions of access reviews, tokens, rules, settings, closed cases, real
response actions, approved exports, runs of playbooks, approvals of language models, days of payment sources, and sign-ins.

## SOC 2

**Add a start for SOC 2** adds 34 controls in our own words, each with the number of a criterion of the Trust Services Criteria (2017, points of focus revised 2022) for
security, availability, confidentiality and processing integrity. The [register](SOC2_REGISTER.md) lists them, with what OriSOC can show for each and what has to come from you.

**OriSOC is not SOC 2 certified, and installing it makes nobody compliant.** An independent examiner looks at your service, your people and your
contracts. OriSOC makes the technical part of the evidence easier to collect. Buy the criteria from their publisher, and decide with the examiner which apply.

Before the period begins: name an owner for each control, write its goal, set how often it is reviewed, and enter the companies that do a part of the work under
**Assurance → Companies**.

## A file for the auditor

**Assurance → Download the signed evidence** makes one file for the period: controls, tests with their samples, the whole list of items behind each sample, companies, and what is missing. It is [signed](ACCESS_AND_EVIDENCE_GUIDE.md#signed-packages), and says what it does not show.

An auditor can also look for himself. Give the account the role `auditor`, and add an audit under **Access → Auditors**: who, which period, and until when. The account sees
Assurance for this period and nothing else. Without an audit it sees nothing.

## For an audit

| Question | Where |
|---|---|
| Who changed this rule, and who approved it? | **Detections**, the rule, History; **Detections → Proposals**; audit log |
| How fast were incidents handled? | **Quick reports → Service levels**, with the number of cases behind each figure |
| Show me one incident | The [evidence package](INCIDENT_RESPONSE_GUIDE.md#evidence-packages) of the case |
| Were logs missing? | **Log sources**, and `gaps.json` in the package |
| Did somebody weaken the monitoring? | Alerts "Protection of the platform changed": deleted sources, rules that were turned off, weaker sign-in, changed roles and more |

These alerts come from the audit log of OriSOC. Somebody with full access to the server could change both, so
[forward the audit log](SECURITY_HARDENING.md#audit) to another system.

## Limits

- Evidence covers what OriSOC sees. It knows nothing about a server that sends no logs.
- Figures are computed when you open the page. For a fixed state, make a [report](REPORTING_GUIDE.md) or a package.
- Policies, attestations and trainings are named as evidence, and are not managed here.
- A [hold](ACCESS_AND_EVIDENCE_GUIDE.md#holds) keeps events beyond their retention. What you keep as evidence in a case is a copy and stays too.
- OriSOC knows nothing about contracts, training, buildings or people who were not entered.
