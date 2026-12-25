# Guide for analysts

All times are in UTC. Times that you type in the period fields are UTC too.

## Start of a shift

1. **Overview** shows open alerts by severity. Select a number to see the list.
2. Under **Alerts**, open the most severe one, set the status to Investigating, and assign it to
   yourself.
3. Look at **Log sources**. A source that is silent, or many events that were not parsed, means that you
   are missing something.

## Work on an alert

An alert page answers these questions, from top to bottom:

| Part | Question |
|---|---|
| Why this was raised | What did the rule look for, and what should you do first? |
| Summary | What happened, in one paragraph? |
| Events | Which log records are behind it? |
| Threat intelligence | Is one of the addresses, domains or files known? |
| Related alerts | What else happened to the same address, user or host in the week around it? |
| Involved | Who and what is affected? Each value opens a log search for the day around the alert. |

**Summaries can be checked.** Below the text you find each query, with its SQL and its result. The text
is written from these results only, by fixed rules or, if your administrator allows it, by a language
model. The note below the text says which. When text and result disagree, trust the result.

**Close it** as Resolved, or as False positive when nothing was wrong. Say why in the note; the next
person with the same alert will look for it. If a rule is often wrong, ask an administrator to exclude the
harmless activity.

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

## Look up a value

Under **Threat intelligence**, or with Look up next to a value in an event. You see your own indicator
lists, and OpenCTI and VirusTotal if they are set up. Addresses and names inside your network are never
sent out.

A result is one opinion. An address that is harmless today can have been bad last week, and shared hosting
serves both.

## Ask

Type a question in plain English:

- `Failed logons by source IP in the last 24 hours`
- `Blocked connections per hour today`
- `Alerts by severity in the last 7 days`
- `Which hosts contacted known indicators?`

Then go on with `and by user?`. If a question is not clear, the assistant asks back. It can only read,
and it shows the SQL that it ran. It counts and ranks; to see the events themselves, use Logs.

Without a language model, the built-in translator knows the common questions above and variations of
them. It says so when it does not understand.

## Report

**Report** shows a period: number of alerts, response times, false positives, rules, hosts, users and
techniques. Print it, save it as PDF, or export it as CSV. Response times count from the moment the alert
was raised to the first change of its status.

## What your role allows

| | Viewer | Analyst | Administrator |
|---|---|---|---|
| Overview and report | Totals only | Yes | Yes |
| Alerts, logs, look-ups, Ask, exports | No | Yes | Yes |
| Read and test rules, see log sources | No | Yes | Yes |
| Change rules, log sources, formats, indicators | No | No | Yes |
| Users, audit log | No | No | Yes |

What you open, search with Ask, look up, export and change is written to the audit log.
