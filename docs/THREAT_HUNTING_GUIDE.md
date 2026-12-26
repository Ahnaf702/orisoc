# Threat hunting guide

Rules find what somebody expected. Hunting looks for the rest: you begin with an idea of what an attacker could have
done, and look whether the logs show it.

- [How to hunt](#how-to-hunt)
- [The tools](#the-tools)
- [Five hunts to begin with](#five-hunts-to-begin-with)
- [From a hunt to a rule](#from-a-hunt-to-a-rule)
- [What the logs cannot show](#what-the-logs-cannot-show)

![One address in the hunting page](images/hunting.png)

## How to hunt

```mermaid
flowchart LR
    idea["Hypothesis:<br/>somebody moves with<br/>stolen accounts"] --> data["Which logs<br/>would show it?"] --> search["Search, count,<br/>compare"] --> judge{"Explained?"}
    judge -- yes --> note["Note it, exclude it"] --> search
    judge -- no --> case["Open a case"]
    search --> rule["Good search:<br/>make a rule"]
```

1. **Write the hypothesis as a sentence** that the logs can answer: "An account signed in to more computers this week
   than in the weeks before."
2. **Check that the logs exist.** No result means nothing when the source is missing. **Integrations, Health** shows what
   arrives.
3. **Begin wide, then exclude what you can explain**, with `-user:svc_backup`. Write down why.
4. **Stop after a set time.** An answer is "found", "explained" or "cannot be seen here". All three are results.

## The tools

| Tool | For |
|---|---|
| **Templates** on the right of Hunting | Ready searches by topic, with their ATT&CK technique |
| **Timeline** | What happened in order, across all sources |
| **Connections** | Which users, computers and addresses belong together |
| **Busiest periods** | The most events, or different values, in a sliding window: password sprays, scans |
| **Rare and common** | Values that almost never occur. Attacks are often among them. |
| **Similar events** | Groups events by the pattern of their text. New and lonely patterns come first. |
| **One subject** | Everything about one account, computer, address or indicator |
| **Text of a report** | Finds the indicators in a pasted report, also when they are written as `hxxp://bad[.]example`, and searches for each |
| [Behavior](ANALYST_GUIDE.md#behavior) | What is unusual compared with the days before |
| [Assistant](ASSISTANT_GUIDE.md) | "Hunt for persistence", "Is there any sign of lateral movement?" |

Similar events work by the text: numbers, addresses, names and ids are replaced by placeholders, and what remains is
the pattern. The score of a group rises when the pattern is new, rare, concerns few computers, or comes with failures or
known indicators. It says how unusual a group is, and not that it is bad.

## Five hunts to begin with

### 1. Movement with stolen accounts

*Somebody uses an account on computers where it was never seen.*

```
action:logon outcome:success source_type:windows fields.LogonType:3,10
```

Busiest periods: group by `user`, count different `host`, 60 minutes, at least 5. Administrators and management
software will be there. Exclude them, and look at who remains.

Or ask the assistant: *Is there any sign of lateral movement in the last 7 days?* It counts accounts and addresses
that reached several computers, remote execution tools and new services, and names what it did not find.

### 2. Something that starts again by itself

*An attacker left a service, a task or an autostart entry.*

```
action:service_installed,task_created
```

Rare and common: by `process`. A service that exists on one computer only deserves a look. Compare its path with
`process_path:*\temp\*,*\appdata\*`.

### 3. Data that leaves

*Somebody sends more than usual to a place that is not usual.*

```
direction:outbound bytes_out>50000000 -dst_port:25
```

Rare and common: by `dst_ip`. Then open the **Network** page for the address, and see when it began.

### 4. Scripts that hide

*PowerShell with an encoded command, or started by an Office program.*

```
process:powershell.exe command_line:*-enc*,*frombase64*,*downloadstring*
```

Look at `parent_process`. `winword.exe` or `outlook.exe` there is rarely harmless.

### 5. A report about an attack on others

Paste the text of the report under **Text of a report**, and open each value. Nothing found? Add the values to the
[indicators](THREAT_INTELLIGENCE_GUIDE.md): the next event with one of them raises an alert, and the last 30 days are
searched again at once.

## From a hunt to a rule

A search that found something real, or that would have, should not depend on somebody hunting again.

1. Save the search, and share it.
2. Under Detections, New rule: paste it, set the number and the time, and test it on the last 24 hours.
3. Write down harmless causes and the first steps. The next analyst sees them on the alert.

[Detection rules](DETECTION_RULE_GUIDE.md) explains the kinds of rules. Use "Something is missing" for hypotheses about
what did *not* happen, such as a change without a ticket before it.

## What the logs cannot show

- Computers without a log source, and what a source does not log. Most systems do not log reads.
- Anything older than the retention time.
- Activity that looks like the work of an administrator, done with the account of an administrator. Ask the person.
