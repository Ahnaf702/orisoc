# Compliance guide

OriSOC can show what stands behind a control: which log sources, rules and searches, how they did in a period, and what
is missing. **It never says that you comply.** An auditor does.

## Set it up

1. **Reports → Controls**, then **Add a start for** PCI DSS 4.0.1, ISO/IEC 27001:2022 or NIST CSF 2.0. This adds 7, 8 and
   6 controls that are about logging and monitoring. They are a start and not the framework. Add others, and your own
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
- There is no hold that keeps events beyond their retention. What you keep as evidence in a case is a copy and stays.
