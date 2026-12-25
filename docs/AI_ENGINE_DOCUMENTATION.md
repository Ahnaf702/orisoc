# AI engine

Vigitara uses three kinds of "AI", and says on every screen which one speaks:

| | What it is | Needs |
|---|---|---|
| [Behavior analysis](#behavior-analysis) | Statistics and machine learning over your own events | Nothing. Runs on the server. |
| [Risk scores](#risk-scores) | Arithmetic with reasons | Nothing |
| [Assistant](#assistant) | Text: answers, summaries, analyses, reports | Nothing. A language model is optional. |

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
| **Observations** | Counted in the database. Each one names events by id and time, and opens them. |
| **Hypotheses** | What it may mean. Nobody has checked them. |
| **Recommendations** | What a person could do next |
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

| Task | Where |
|---|---|
| Ask for numbers in plain English | Ask |
| Explain an alert | Alert, Write summary |
| Analyze a case: what happened, what it may mean, what to do | Case, Analyze |
| Everything about an account, a computer, an address, a file | Hunting, One subject |
| What services and your own events know about an indicator | Hunting, One subject, or Threat intelligence |
| What a technique means, and which rules look for it | Select a technique anywhere |
| Executive summary | Reports, Executive security report |
| Investigation report | Case, Create report |

**Without a language model**, fixed rules write all of these texts. Ask then understands common questions
and variations of them, and says so when it does not. This is also what happens when a model does not answer.

**How a question is answered**

1. The provider turns the question into SQL, a question back, or a refusal.
2. The guard parses the SQL and checks it against a list of tables, columns and functions. What runs is
   written again from the checked syntax tree.
3. The account `vigitara_ai` runs it, read-only, under limits that ClickHouse enforces.
4. The explanation is written from the result. The page shows the SQL.
5. Question, SQL and outcome are in the audit log.

The layers behind this are in [Security](SECURITY_HARDENING.md#assistant).

## Connect a language model

| Provider | Settings |
|---|---|
| A local server, such as Ollama or vLLM | `AI_PROVIDER=openai_compatible`, `AI_BASE_URL=http://host.docker.internal:11434/v1`, `AI_MODEL=...` |
| OpenAI, Azure OpenAI and other services with `/chat/completions` | `AI_PROVIDER=openai_compatible`, `AI_API_KEY`, `AI_MODEL`, and `AI_BASE_URL` unless it is OpenAI |
| Anthropic | `AI_PROVIDER=anthropic`, `AI_API_KEY`, `AI_MODEL` |

A local model keeps everything inside. It has to follow a JSON format, which small models often fail; the
answer is then written by the fixed rules.

**Status.** The adapters were tested with simulated answers of both interfaces, not with a real model or
service.

## What a provider receives

| Setting | The provider receives |
|---|---|
| Default | The question, after removing emails, keys and card-like numbers, and the definitions of the tables that may be read |
| `AI_SHARE_AGGREGATES=true` | Also up to 50 rows of an aggregated result, to word the answer |
| `AI_SHARE_ALERT_CONTEXT=true` | Also the evidence behind an alert or case: counts, actions, times, rule names, public addresses. Users, hosts, internal addresses and internal domains are replaced by names such as `user_1`, and put back in the answer. |
| Never | Log lines, credentials, results that name users, hosts or addresses |

Log text can hold instructions that an attacker wrote for the model. It is marked as untrusted, shortened, and
can at worst change the wording of a text, next to which the numbers from the database are shown.
