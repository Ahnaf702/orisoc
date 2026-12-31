# AI SOC Assistant: user guide

Ask about your own data in plain English. The assistant searches OriSOC, shows what it found with the time, the
source and the id of each event, and says what is known and what is only possible.

- [What to ask](#what-to-ask)
- [Read an answer](#read-an-answer)
- [Work through an incident](#work-through-an-incident)
- [What it cannot do](#what-it-cannot-do)
- [Use it from a program](#use-it-from-a-program)

![An answer with its evidence](images/assistant.png)

## What to ask

Open **Assistant**, or select **Ask the assistant** on an alert, a case or an attack chain. There, "this alert" and
"this incident" mean the page that you came from.

| You want | Ask, for example |
|---|---|
| Sign-ins that look wrong | *Show me all suspicious login activities from the last 24 hours* |
| An alert explained, with what belongs to it | *Investigate this alert and identify related events* |
| A yes or no about a tactic, with reasons | *Determine whether these events indicate possible lateral movement* |
| What happened in order | *Generate an attack timeline for this incident* |
| Who and what is affected | *Identify the affected endpoints and associated users* |
| Techniques | *Explain which MITRE ATT&CK techniques are relevant* |
| A summary with next steps | *Summarize this incident and recommend investigation steps* |
| Everything about a value | *Find additional events associated with this malicious IP address* |
| Events by description | *Failed logons of alice since Monday*, *PowerShell with encoded commands on ws-17* |
| Numbers | *Top 10 blocked addresses this week* |
| People and computers | *Which users are risky?*, *Assess the risk of dc01* |
| Hunting | *Hunt for persistence*, *Group similar events on web01* |
| Your own defense | *Explain rule ORI-AUTH-003*, *Which techniques have no rule?*, *Which log sources are silent?* |
| A report by others | Paste the text and ask *Do we see any of this?* |
| Text for others | *Write an executive briefing for the last 7 days*, *What is the security posture?* |

Name a time ("yesterday", "since Monday 8:00", "last 6 hours"), an account, a computer or an address when you know it.
Without a time, most questions look at the last 24 hours, and the answer says which period it used. All times are UTC.

Go on with short questions: *and on dc01?*, *only the failed ones*, *what about yesterday?*

## Read an answer

| Part | Meaning |
|---|---|
| **What the data shows** | Facts. Each has a mark such as `e2` that opens its evidence. |
| **What it may mean** | Hypotheses. Nobody has confirmed them. They say what would confirm or refute them. |
| **What to do next** | Suggestions. Nothing of it was done. |
| **Limits** | What was not looked at, or cannot be seen |
| **Evidence** | The searches that ran, the numbers, and events with id, time and source. Every one opens in Logs. |
| **Steps** | Which tools were used, and who chose them: rules or a model |

At the end you see who wrote the text: the fixed rules of OriSOC, or a language model with its name.

**Check before you act.** Open the evidence behind the sentence that matters. A search can be right and still miss
something, because a log source is silent or a field is empty.

## Work through an incident

An example with the [demo](DEMO.md) data. Open the alert "Successful logon after brute force", and select **Ask the
assistant**:

1. *Investigate this alert and identify related events.* It explains the rule, lists other alerts of the same
   account and address, and names the attack chain when there is one.
2. *Identify the affected endpoints and associated users.* A table with computers, accounts, owners and importance.
3. *Generate an attack timeline.* Alerts and events in order, with the ATT&CK tactic of each.
4. *Find additional events associated with this address.* What else it did, since when, and what threat intelligence says.
5. *Summarize this incident and recommend investigation steps.*

Then open a case and copy what you confirmed into it. Conversations are private to you, and are deleted after 90
days (your administrator can change that). A case is the place for what has to last.

**Runbooks.** "Is there a runbook for phishing?" finds the approved documents of your team on the page
[Knowledge](AI_INTEGRATION_GUIDE.md#knowledge-of-your-team), with the revision that was used.

## What it cannot do

- **It cannot change anything.** It does not block, isolate, close, or write rules. Response actions need a person who
  asks for them and another who approves them.
- **It sees what you may see.** Without the permission for cases, it does not know that there are any.
- **It only knows your tenant.**
- **It does not know what was not logged.** No finding is not the same as no attack.
- **It can misunderstand.** It then answers another question than the one you asked. Look at the title and the period
  of the evidence, and ask again in other words. When it is not sure, it asks back.
- **Text in logs can try to give it orders.** It treats them as data. If an answer looks as if a log entry had
  written it, tell your administrator, and look at that entry: somebody tried something.

Without a language model, fixed rules read the question and write the answer. They know the kinds of questions above
in many wordings, and say so when they do not understand one. A model helps with unusual wordings and reads better. It
uses the same tools and gets no more rights.

## Use it from a program

```sh
curl -s https://soc.company.example/api/v1/assistant/conversations \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}'
# {"id": "0b9e...", ...}

curl -s "https://soc.company.example/api/v1/assistant/conversations/0b9e.../messages?wait=60" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"question": "Show me all suspicious login activities from the last 24 hours"}'
```

The answer has `headline`, `statements` with their kind and references, `evidence` with `event_id`, `timestamp` and
`source`, and `steps`. The [API documentation](API_DOCUMENTATION.md) has all fields.
