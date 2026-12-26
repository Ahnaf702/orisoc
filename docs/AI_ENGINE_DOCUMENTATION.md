# AI engine

OriSOC uses three kinds of "AI", and says on every screen which one speaks:

| | What it is | Needs |
|---|---|---|
| [Behavior analysis](#behavior-analysis) | Statistics and machine learning over your own events | Nothing. Runs on the server. |
| [Risk scores](#risk-scores) | Arithmetic with reasons | Nothing |
| [Assistant](#assistant) | Text: answers, summaries, analyses, reports | Nothing. Language models are optional. |

**None of them can do anything.** Their output is text and numbers for people. No code path leads from it to
a response action, a rule or a setting, and a test checks that.

- [How far to trust it](#how-far-to-trust-it)
- [Behavior analysis](#behavior-analysis)
- [Risk scores](#risk-scores)
- [Assistant](#assistant)
- [Connect a language model](#connect-a-language-model)
- [What a provider receives](#what-a-provider-receives)

## How far to trust it

| Label | Meaning |
|---|---|
| **Observed** | Counted in the database. Each one names events by id and time, and opens them. |
| **May mean** | What it may mean. Nobody has checked them. |
| **Next steps to consider** | What a person could do next |
| **Limits** | What the analysis could not see |

When a language model writes, an observation without an existing event id is thrown away. The
text says "written by fixed rules" or names the model.

## Behavior analysis

Once an hour (`BEHAVIOR_INTERVAL_MINUTES`), the last 24 hours of every user, host and address are
compared with the days before (`BEHAVIOR_HISTORY_DAYS`, 21).

| Model | Finds | How |
|---|---|---|
| **Own baseline** | A user who fails to sign in 60 times instead of 2, a host that sends 5 GB instead of 40 MB | Distance from the median of the own days, measured in median deviations. A few bad days in the past do not shift it. From 4 deviations on, it is a finding. |
| **First time** | A program that never ran on this host and hardly on any other, a sign-in at an hour that is new for this user | Comparison with all days of the history |
| **Peers** | A combination of numbers that no other user or host has, although no single one is extreme | An isolation forest (scikit-learn) over all users or hosts of the day |

It watches logons, failed logons, administrative actions, denied connections, bytes sent, computers,
destinations, ports and programs.

**Each finding says why**: the number, the usual number, over how many days, a search that shows the events,
ATT&CK techniques, a score, and a confidence.

- **Score**, 0 to 100: how unusual it is. 4 deviations are 50 points, 8 are 75.
- **Confidence**: how much history there is. It never gets above 85, because behavior alone proves nothing.
- **Risk** of a user or host combines its findings. From `BEHAVIOR_ALERT_SCORE` (80) on, it raises the alert
  "Unusual behavior".

**What it needs and cannot do.** 5 days of history before anything is unusual, 10 days with logons for
the hour of sign-in, and 20 users or hosts for the peers. In the first weeks there are few findings. New
employees, moves and projects look unusual. An attacker who was there from the beginning looks normal. It
does not learn from closed alerts.

**Account takeover, DLL hijacking and similar patterns** are found by rules and behavior together. For
example, "Successful logon after brute force" is a rule, the strange hour of the sign-in is a finding, and
both raise the risk of the same alert.

## Risk scores

**Of an alert**, 0 to 100, with every part shown on the alert:

| Part | Points |
|---|---|
| Severity of the rule | 5 to 85 |
| Confidence of the rule | up to 10 more or 15 fewer |
| Threat intelligence knows a value | up to 10 |
| Importance of the asset | 8 fewer for low, 8 more for high, 16 more for critical |
| The asset has a vulnerability that attackers use | 10 |
| Unusual behavior of the user or host | up to 10 |

**Of an asset**: importance, open vulnerabilities, open alerts and behavior. **Posture**, on the overview,
starts at 100 and loses points for what is open now. It is an order of work, not a measurement of safety:
it knows nothing about systems that send no logs.

## Assistant

The [AI SOC Assistant](ASSISTANT_GUIDE.md) answers questions with tools that read your data. This is how it works inside.

| Step | What happens | Code |
|---|---|---|
| Read | Fixed rules find the period, accounts, computers, addresses, ids, tactics and the intent | `app/ai/soc/reading.py` |
| Choose | A list of rules maps the intent to tools. Only when none fits, a language model may choose from the same tools. | `router.py`, `writer.py` |
| Collect | Each tool checks the permission of the person, reads, and adds evidence `e1`, `e2` with events, numbers and searches | `tools.py`, `tools_cases.py`, `tools_overview.py` |
| Write | The tools write facts, hypotheses and advice themselves. A model may word them anew, if the policy allows it. | `writer.py` |
| Check | A sentence of a model is removed when it names no evidence, or names or numbers that are not in it | `writer.py` |

The same modules also work without a conversation:

| Task | Where |
|---|---|
| Explain an alert | Alert, Write summary |
| Analyze a case: what happened, what it may mean, what to do | Case, Analyze |
| Everything about an account, a computer, an address, a file | Hunting, One subject |
| What services and your own events know about an indicator | Hunting, One subject, or Threat intelligence |
| What a technique means, and which rules look for it | Select a technique anywhere |
| Executive summary | Reports, Executive security report |
| Investigation report | Case, Write report |
| Numbers with SQL and a chart | Questions as SQL |

**Without a language model**, fixed rules write all of these texts. This is also what happens when a model does not
answer, or answers in the wrong form.

**Questions as SQL** is the only place where a model writes a query:

1. The provider turns the question into SQL, a question back, or a refusal.
2. The guard parses the SQL and checks it against a list of tables, columns and functions. What runs is written again from
   the checked syntax tree.
3. The account `orisoc_ai` runs it, read-only, under limits that ClickHouse enforces.
4. The explanation is written from the result. The page shows the SQL.
5. Question, SQL and outcome are in the audit log.

The layers behind this are in [Security](SECURITY_HARDENING.md#assistant).

## Connect a language model

Under AI settings, or in `.env`. The [AI integration guide](AI_INTEGRATION_GUIDE.md) has the providers, a model on your own
server, the fallback order, and what was tested.

## What a provider receives

A model inside the organization gets what an answer needs. A hosted one gets the text of the question, and beyond that
only what the [policy](AI_INTEGRATION_GUIDE.md#the-policy) allows: totals, summaries of alerts and cases, or fields of
single events, with other names for users, computers, internal addresses and domains.

Never sent, to any model: original log lines, credentials, settings, passwords, keys and card numbers.

Log text can hold instructions that an attacker wrote for the model. It is marked as untrusted, shortened, and
can at worst change the wording of a text, next to which the evidence from the database is shown.
