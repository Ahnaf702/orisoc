# Guide for analysts

All times are in UTC. Times that you type in the period fields are UTC too. The button at the top right
switches between the dark and the light look.

| Page | Answers |
|---|---|
| Overview | How bad is it now, and what should I look at first? |
| Live events | What is coming in this minute? |
| Alerts, Cases | What was found, and who works on it? |
| [Attack chains](#attack-chains) | Which alerts belong to one attack? |
| Logs | Which records match this search? |
| [Hunting](#hunting) | What did nobody look for yet? |
| [Behavior](#behavior) | Who does something unusual? |
| [Network](#network) | Who talks to whom, and how much? |
| [Assistant](#assistant) | Anything of this, asked in plain English |
| [Questions as SQL](#ask) | How many, how often, since when? |
| Integrations | Does everything send that should, and what went wrong? |
| Detections | Which rules exist, and which ATT&CK techniques do they cover? |
| Threat intelligence | Is this value known? |
| Response | What was done, and what waits for approval? |
| Assets | What do we have, how important is it, what is wrong with it? |
| Reports | What do I show to others? |

## Start of a shift

1. **Overview** shows open alerts by severity, and a posture score with its reasons. Select a number to see
   the list.
2. Under **Alerts**, sort by risk, open the first one, set the status to Investigating, and assign it to
   yourself.
3. Look at **Integrations**. A source that is silent, or many events that were not understood, means that you
   are missing something.

## Work on an alert

An alert page answers these questions, from top to bottom:

| Part | Question |
|---|---|
| Why this was raised | What did the rule look for, what can be a false alarm, and what should you do first? |
| Risk | Why is the score this high? Each line is one reason with its points. |
| Summary | What happened, in one paragraph? |
| Events | Which log records are behind it? |
| Threat intelligence | Is one of the addresses, domains or files known? |
| Related alerts | What else happened to the same address, user or host in the week around it? |
| Involved | Who and what is affected? Each value opens a log search for the day around the alert. |

**Summaries can be checked.** Below the text you find each query, with its SQL and its result. The text
is written from these results only, by fixed rules or, if your administrator allows it, by a language
model. The note below the text says which. When text and result disagree, trust the result.

**More than one alert, or real work to do?** Select Open a case. The
[incident response guide](INCIDENT_RESPONSE_GUIDE.md#from-alert-to-closed-case) shows the steps from there.

**Not sure what it means?** Select Ask the assistant, and *Investigate this alert and identify related events*.

**From an event to its alerts.** Open an event in Logs: it lists the alerts that it is part of.

**Close it** as Resolved, or as False positive when nothing was wrong. Say why in the note; the next
person with the same alert will look for it. If a rule is often wrong, ask an administrator to exclude the
harmless activity.

## Attack chains

![Stages of an attack chain](images/chain.png)

Single alerts often look harmless. **Attack chains** shows alerts that share an account, a computer or an address, in the
order of ATT&CK tactics: initial access, then new rights, then data that leaves. Open one to see its stages, the values
that connect them, and its alerts. **Open a case** takes all of them along. When the connection is a coincidence, such as
two administrators at work, dismiss it.

How chains are found is in the [rule guide](DETECTION_RULE_GUIDE.md#from-alerts-to-attack-chains).

## Search

Open **Logs**. Terms are joined with *and*.

| Write | To find |
|---|---|
| `user:alice` | Events of alice |
| `user:alice,bob` | Events of alice or bob |
| `-host:web01` | Everything except web01 |
| `action:logon outcome:failure` | Failed logons |
| `src_ip:203.0.113.0/24` | A network |
| `dst_port:3389` or `dst_port>=49152` | A port, or a range |
| `severity>=high` | High and critical |
| `process:power*` | Any end. A star stands for any text. |
| `command_line:"*-enc *"` | Text with spaces needs quotes |
| `threat_indicator:*` | Any value: events that match an indicator |
| `fields.auth_method:password` | A field that only this kind of log has |
| `"Failed password"` | Words in the original record |
| `*DownloadString*` | Any part of the original record. Slower than whole words. |

"How to search" on the page lists all fields. Capital letters do not matter.

- Select a bar in the chart to look at that period.
- **Most common values** counts one field, and a value adds it to the search.
- Open an event to see all fields and the original record. **Only this** and **Without** change the
  search. **One hour around** shows what else the same address, user or host did.
- The address of the page holds the whole search. Copy it into a note or a message.
- **Export CSV** saves up to 50,000 events with all fields.

## Hunting

![The connections of one address](images/hunting.png)

Hunting is a search without an alert. Choose a template on the right, such as "Office program started a shell",
or build a search from fields. Then look at the same events in different ways:

| View | Shows |
|---|---|
| Events | The records |
| Timeline | What happened in order, from all sources together |
| Connections | Which addresses, users and hosts belong together |
| Busiest periods | The most events, or different values, within a sliding window: which address had the most failed logons in any ten minutes? |
| Rare and common | How often each value occurs. Attacks are often among the rare ones. |
| Similar events | Groups by the pattern of their text, unusual ones first |
| One subject | Everything about one account, computer, address or indicator, as an analysis |
| Text of a report | The indicators in a pasted text, and whether you have seen them |

The [threat hunting guide](THREAT_HUNTING_GUIDE.md) has a method and five hunts to begin with. Your last 200 searches are under Recent. Save the good ones, and share them with your colleagues.

## Behavior

Users, hosts and addresses with their risk, and why: "60 failed logons on this day. Usual are 2, measured over
21 days." Every finding opens its events. Unusual is not the same as bad: read
[what the models can and cannot do](AI_ENGINE_DOCUMENTATION.md#behavior-analysis).

## Network

![Who talks to whom](images/network.png)

Built from firewall logs and network flows: traffic over time, the addresses that send the most, scans,
protocols that do not belong there, and who talks to whom. Select an address to follow it.

## Look up a value

Under **Threat intelligence**, or with Look up next to a value in an event. You see your own indicator
lists, and OpenCTI and VirusTotal if they are set up. Addresses and names inside your network are never
sent out.

A result is one opinion. An address that is harmless today can have been bad last week, and shared hosting
serves both.

## Assistant

![An answer with its evidence](images/assistant.png)

Ask in plain English, and get an answer with the events behind it: *Show me all suspicious login activities from the last
24 hours*. On an alert, a case or an attack chain, **Ask the assistant** begins a conversation about it. The
[assistant guide](ASSISTANT_GUIDE.md) has the questions that it knows, and how to read an answer.

## Drafts

**Drafts** has eight workflows: triage of an alert, investigation, hunting plan, detection, a case for the next shift, response, indicators, and a report for managers. Each one reads
what you may read, and writes a draft:

- **Facts**, each with its evidence. A statement without evidence is taken out, and the page says how many.
- **What could explain it**, harmless explanations too. Not proven.
- **What is missing**: logs that do not exist, searches that failed. "Found nothing" and "was not allowed" are different things here.
- **What to check next**, and the searches, to open and change.

When there is not enough evidence, the draft says so and claims nothing. **Accept**, **accept with changes** or **reject** it. Nothing in OriSOC changes by itself, and the original severity of an
alert stays. Without a model, fixed rules write the draft.

## Boards and notebooks

**Boards** show searches that your team looks at every day: one number, a course over time, or the most frequent values. Everybody sees the figures with their own rights.

**Notebooks** keep a hunt: the question, the period, notes, searches with their results, and a conclusion. Each result has its time, its person and a sum. **Run again** replaces it. Others can
repeat what you did.

**Hunting → Two searches** joins two searches by a field: which accounts failed to sign in *and* approved a payment? Or: which did the first and not the second? With "within minutes", the second has to
follow the first. When one side found too much, the page says that something can be missing.

Searches also understand expressions: `command_line=~"(?i)-enc\\s"`. They use RE2, which cannot run forever.

## Work together

| | |
|---|---|
| Many alerts at once | Choose them in the list, then set status, person and note. Closing needs a reason. Each one that did not work is named. |
| Tasks | On the page of a case, with a person and a time |
| Duty | Who is on duty now and in the next two weeks. Messages can go to `duty:NAME`. |
| Handover | **Duty → Hand over your open work**. It moves when the next person takes it over, and not before. |
| Tickets | Link a case with Jira or ServiceNow. Mark a note with "Also send this note to the linked ticket". When both sides changed the state, OriSOC asks you. |
| Ask a computer | On the page of a case, when Fleet is connected: processes, connections, accounts, start programs. It reads, and changes nothing. |

## Playbooks

A playbook is a plan with steps: an action, a question to a person, a branch, a wait, a note, or a report from another system. **Playbooks** lists them with their runs.

- Somebody writes one, and **another person** puts it into use. A change makes it a draft again.
- Actions follow the same rules as always: simulation unless set up otherwise, and a second person for a real one.
- **Stop and undo** asks to take back what this run did.
- **Stop all playbooks** holds everything, until somebody turns it on again.

## Ask

**Questions as SQL** is for numbers and charts:

- `Failed logons by source IP in the last 24 hours`
- `Blocked connections per hour today`
- `Alerts by severity in the last 7 days`
- `Which hosts contacted known indicators?`

Then go on with `and by user?`. If a question is not clear, it asks back. It can only read, and it shows the SQL that it
ran. It counts and ranks; to see the events themselves, use Logs or the assistant.

Without a language model, the built-in translator knows the common questions above and variations of them. It says so
when it does not understand.

## Report

**Reports** shows a period: number of alerts, response times, false positives, rules, hosts, users and
techniques. Create a report as PDF and CSV from it, or let one be made every day,
week or month. The kinds are in the [incident response guide](INCIDENT_RESPONSE_GUIDE.md#reports). Response times count from the moment the alert
was raised to the first change of its status.

## What your role allows

| | Viewer | Analyst | Administrator |
|---|---|---|---|
| Overview and report | Totals only | Yes | Yes |
| Alerts, logs, look-ups, assistant, exports | No | Yes | Yes |
| Work on cases and assets, ask for response actions | No | Yes | Yes |
| Read and test rules, see log sources | No | Yes | Yes |
| Approve live response actions | No | No | Yes |
| Change rules, log sources, formats, indicators, report schedules | No | No | Yes |
| Users, roles, audit log, policy for language models | No | No | Yes |
| Inputs, credentials, connection tests, language model providers | No | No | Only administrators of the first tenant |

Your organization can define roles of its own. The menu shows only the pages that your role may open.

What you open, search with Ask, look up, export and change is written to the audit log.
