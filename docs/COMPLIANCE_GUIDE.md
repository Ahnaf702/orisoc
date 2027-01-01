# Compliance guide

OriSOC can show what stands behind a control: which log sources, rules and searches, how they did in a period, and what
is missing. **It never says that you comply.** An auditor does.

## Set it up

1. **Reports → Controls**, then **Add a start for** PCI DSS 4.0.1, ISO/IEC 27001:2022, NIST CSF 2.0 or [SOC 2](#soc-2). The first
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
| How fast were incidents handled? | **Reports → Service levels**, with the number of cases behind each figure |
| Show me one incident | The [evidence package](INCIDENT_RESPONSE_GUIDE.md#evidence-packages) of the case |
| Were logs missing? | **Log sources**, and `gaps.json` in the package |
| Did somebody weaken the monitoring? | Alerts "Protection of the platform changed": deleted sources, rules that were turned off, weaker sign-in, changed roles and more |

These alerts come from the audit log of OriSOC. Somebody with full access to the server could change both, so
[forward the audit log](SECURITY_HARDENING.md#audit) to another system.

## Limits

- Evidence covers what OriSOC sees. It knows nothing about a server that sends no logs.
- Figures are computed when you open the page. For a fixed state, write a report or make a package.
- A [hold](ACCESS_AND_EVIDENCE_GUIDE.md#holds) keeps events beyond their retention. What you keep as evidence in a case is a copy and stays too.
- OriSOC knows nothing about contracts, training, buildings or people who were not entered.
