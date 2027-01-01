# Playbook guide

A playbook says what the team does about a kind of alert, step by step. OriSOC does the steps that a program can do, asks people where they decide, and writes everything into the case.

**Nothing here touches a real system by itself.** Response actions are simulated unless an administrator [turned live actions on](INCIDENT_RESPONSE_GUIDE.md#turn-on-live-actions), and then each one waits for a second person. A playbook cannot approve,
and no playbook has a step that could stop or start a payment.

- [Take a ready one](#take-a-ready-one)
- [Write your own](#write-your-own)
- [The steps](#the-steps)
- [What starts it](#what-starts-it)
- [Try it](#try-it)
- [What happens when something goes wrong](#what-happens-when-something-goes-wrong)
- [Limits](#limits)

## Take a ready one

![A ready playbook](images/playbook.png)

**Playbooks → Library** has twelve:

| Playbook | It leads to |
|---|---|
| Phishing | Other recipients, sessions ended, computer isolated, new password |
| Suspicious sign-in or stolen session | The person confirms or not, sessions ended, a look at what the account did |
| Malware and ransomware | Evidence first, a check of important services, isolation, recovery |
| Suspicious network activity | A block with an end, and a check whether it worked |
| Data exposure and insider risk | A closed group, and a referral to those who may investigate people |
| Privileged or cloud change | Was it approved? If not, undo it and look again |
| Payment or SWIFT anomaly | Evidence, and a restricted referral to the fraud team. It stops no payment. |
| Vulnerable critical asset | Ticket, protection until the repair, and a check that it was repaired |
| Telemetry failure or tampering | Where it broke, a message by another way, and what was lost |
| Threat intelligence match | How old and how sure it is, who else met it in older logs |
| Major incident and escalation to authorities | One leader, a rhythm of updates, and texts for the legal approval |
| False positive and closure | A reason, a better rule or an exception with an end |

1. Open one. Read who decides, what it needs, and what people do when a step cannot be undone.
2. **Take it as a draft**. It is now yours: change names, groups and times.
3. Under **Start and recovery** choose the rules that start it, or leave it empty so that only people do.
4. **Try it**, then ask a colleague to open it and **Put it into use**. Nobody can do that with the own draft.

They are general. Somebody who knows your bank has to adapt them: who is called, which systems are never isolated, who may decide at night.

## Write your own

**New playbook** opens the editor. It has one content and four views: **Picture**, **List**, **Start and recovery**, and **Definition**, which is the same as text. Everything that the picture can do, the list can do with a keyboard.

Choose a step, change its fields beside the picture, or add one after it. **Check the actions** says for each action what would happen here, with the present settings: simulated, waits for a person, or refused because the target is protected.

Names in braces are values of the run: `{user}`, `{host}`, `{src_ip}`, `{rule}`, and the answers and results of earlier steps.

## The steps

| Step | What it does |
|---|---|
| Action | Asks for a response action. The [rules for actions](INCIDENT_RESPONSE_GUIDE.md#response-actions) decide. It can go another way when it failed or was refused, and can be undone when the run is stopped. |
| Question | A person chooses an answer. It can need somebody who may approve, and can go on by itself after a time. |
| Branch | The first condition that is true decides |
| Note | Writes into the case, and can add a task |
| Wait | Some minutes |
| At the same time | Two to eight ways at once. It goes on when all are done, or the first. |
| Again | Repeats steps, at most 20 times, until a condition holds |
| Another playbook | Runs it and waits for it |
| Maintenance window | Waits until the hours in which changes are allowed, unless it is an emergency |
| Look into the logs | A search. "Is there still traffic after the block?" It only reads. |
| Answer of another system | Waits for a call to an address that is good for this one step |

A run has at most 60 steps in its definition and does at most 300, so a wrong loop ends.

## What starts it

| Start | How |
|---|---|
| A person | **Start**, with the values that it needs |
| An alert | Named rules, or any from a severity on |
| A case | New cases from a severity on |
| The clock | Each hour, day or week, in a time zone |
| Another system | A signed call, see below |

**Exceptions** keep it from starting, such as the account of a phishing exercise. **Once per** user and time keeps ten alerts from starting ten runs. **Values without which it does not start** keep it from running with nothing to work on.

### From another system

Name the allowed values under **Start and recovery**, put it into use, and get its address and key:

```sh
curl -s -H "Authorization: Bearer $TOKEN" https://soc.example.com/api/v1/playbooks/$PLAYBOOK/webhook
```

```python
import hashlib, hmac, json, time, urllib.request

address, key = "https://soc.example.com/api/v1/hooks/playbooks/default/…", "…"      # from the answer above
body = json.dumps({"user": "anna", "host": "pc-7"}).encode()
moment = str(int(time.time()))
signature = hmac.new(key.encode(), moment.encode() + b"." + body, hashlib.sha256).hexdigest()
urllib.request.urlopen(urllib.request.Request(address, body, {
    "Content-Type": "application/json", "X-OriSOC-Timestamp": moment, "X-OriSOC-Signature": signature}))
```

A call is good for five minutes and once. Other values than the named ones are refused.

## Try it

![A dry run](images/playbook-dry-run.png)

A **dry run** follows the steps with invented answers: what people say, which actions work, what the search finds. It asks for no action, reads no log and touches no case. Each ready playbook brings examples, and they are its tests too.

## What happens when something goes wrong

| | |
|---|---|
| A server restarts | The run goes on at the step where it was. A step that was done is not done again. |
| The same alert, answer or call comes twice | It counts once |
| An action fails or is refused | The run takes the way "on failure". Without one, it ends as failed and says so in the case. |
| The approval comes too late | It is refused. The run has gone on. |
| A playbook is changed while it runs | The run keeps the version that it began with |
| **Stop** | The run ends. **Stop and undo** also asks to undo its actions, and that needs the same approval. |
| **Stop all playbooks** | Every run of the tenant stands still until somebody turns them on again |

## Limits

- "Accepted" by another system is not "done". A step **Look into the logs** or a question after an action is the check, and the ready playbooks have one.
- Live actions were tested with simulated receivers only. See [what was not tested](TEST_REPORT.md#what-was-not-tested).
- The picture places the steps by itself. They cannot be dragged.
