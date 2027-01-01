# Banking guide

How a bank connects payment systems, what OriSOC finds in them, and how it notices that events are missing. **OriSOC reads
copies of events. It authorizes, stops and settles no payment.**

- [What is stored, and what is not](#what-is-stored-and-what-is-not)
- [Connect a system](#connect-a-system)
- [The rules](#the-rules)
- [Lists](#lists)
- [Is the day complete?](#is-the-day-complete)
- [Impossible travel](#impossible-travel)
- [When too much arrives](#when-too-much-arrives)
- [Who sees what](#who-sees-what)
- [Before you rely on it](#before-you-rely-on-it)

Everything was tested with invented records. **No core banking system, switch, ATM or security module was connected.**

## What is stored, and what is not

This happens before a record is stored, and on a remote collector before it leaves the branch:

| In the record | What OriSOC keeps |
|---|---|
| PIN, PIN block, card check number, magnetic track, passwords, one-time codes, parts of keys | Nothing. They are removed. |
| Names, phone numbers, addresses and the purpose of a payment | Nothing |
| Card number | A token and the last four digits: `crd_…_1111` |
| Number of a payment, account, customer, beneficiary | A token: `txn_…`, `acc_…`, `cus_…`, `ben_…` |
| Amount | A whole number in the smallest unit, `fields.amount_minor` |
| People who work with the system | Their user name. Rules about separated duties need it. |

The same number gives the same token within one tenant, so events still belong together. Nobody can turn a token back. To find
a payment, your own system calculates the token, or you search by time and amount.

`DATA_TOKEN_KEY` makes the tokens. `init-env.sh` creates it.

- **Keep a copy outside of the server.** A new key gives new tokens, and old events no longer match new ones.
- Remote collectors need the same key. Ansible copies it. With Compose, copy it into `collector.env`.
- Without a key the numbers are removed, and rules cannot join the events of a payment. Such events say "partly read".

Logs of other systems can contain card numbers by mistake. `MASK_CARD_NUMBERS=true` looks for numbers with a valid check digit
in all logs. It takes a little time for each line, and a long number of another kind can be mistaken for a card.

## Connect a system

Products of banks have formats of their own, and their manuals are not public. So there is one format that an export, a query or
a small program fills, and two public standards:

| Parser | For |
|---|---|
| `banking` | The format below, for every system |
| `card_switch` | Messages of a card switch as JSON, with the numbers of the data elements of ISO 8583: `{"mti": "0210", "de39": "00", …}` |
| `payment_message` | XML messages of ISO 20022: pacs.008, pacs.009, pacs.004, pacs.002, pain.001, pain.002 |

Add a log source with this parser under **Log sources**, then send by HTTPS, syslog, a file, a queue, or let OriSOC read a
[database view](INTEGRATION_GUIDE.md). One record:

```json
{"bank_event": "payment.approved", "system": "core_banking", "time": "2027-01-03T10:15:00+06:00",
 "transaction": "T-0099", "initiator": "nadia", "approver": "tareq", "amount": 250000.00, "currency": "BDT",
 "account": "10003", "to_account": "20017", "branch": "Dhaka 1", "channel": "branch", "ip": "10.20.0.15",
 "sequence": 4711, "business_date": "2027-01-03"}
```

**Systems:** `core_banking`, `payment_switch`, `atm`, `card_processing`, `treasury`, `interbank_messaging`, `mobile_banking`,
`internet_banking`, `privileged_access`, `database_audit`, `hsm`.

| Events | |
|---|---|
| Payments | `payment.created`, `payment.approved`, `payment.released`, `payment.rejected`, `payment.reversed` |
| Cards and cash | `card.authorized`, `card.declined`, `cash.withdrawn`, `cash.cassette_opened` |
| Master data | `beneficiary.added`, `beneficiary.changed`, `limit.changed`, `account.reactivated` |
| Customer records | `customer.viewed`, `customer.exported` (with `records`) |
| End of day | `batch.closed`, `day.closed` (with `records`, `first_number`, `last_number`, `amount`) |
| Messages | `message.sent`, `message.received` |
| People | `logon`, `logoff`, `device.registered`, `role.changed`, `user.created`, `user.locked` |
| Privileged access | `session.started`, `session.ended`, `credential.checked_out`, `command.run` |
| Databases and audit | `query.run`, `audit.stopped`, `audit.started`, `parameter.changed` |
| Security modules | `key.used`, `key.generated`, `key.exported`, `key.deleted`, `hsm.tamper`, `hsm.authorized_state` |

Three fields keep rules quiet when something was agreed:

- `"maintenance": true` for work in an announced window
- `"exception": "CHG-12"` for an approved exception. Write the number of the approval.
- `reason_code` for a reason that your system knows

An event that is not in the table is stored and marked as partly read, so it shows up under the health of the source.

Try it with invented data: `python3 scripts/bank_example.py`. [API examples](API_EXAMPLES.md) explains each step.

## The rules

22 rules, `ORI-BANK-001` to `ORI-BANK-022`, in the [rule catalog](DETECTION_RULE_CATALOG.md). Each has examples for what is
suspicious, what is allowed and what is maintenance. They find, among others:

- one person who enters and approves the same payment, also when the steps are minutes apart
- a large payment soon after its beneficiary, a limit, or the rights of the approver changed
- a dormant account that wakes up and pays
- many customer records read or exported
- unusual reversals, and service accounts that work by hand
- audit logs that stop, keys that are exported, and a security module that reports tampering

**The amounts are ours, not yours.** "Large" is 10,000.00 in most currencies. Copy the rule, set your number, and compare it with past
events as a [proposal](DETECTION_RULE_GUIDE.md#change-a-rule-with-a-second-pair-of-eyes) before it is used.

An alert is a question for a person in your fraud team. Send these alerts there with a route under **Messages**, and keep the
cases in a [compartment](ACCESS_AND_EVIDENCE_GUIDE.md#compartments) when they are about colleagues.

## Lists

**Payments → Lists.** A list has a name, and each entry has an origin and an end. In a search or a rule, `user:@service_accounts`
means "one of this list", and `NOT user:@payment_applications` means "none of it".

Two lists are used by the rules. Without them, those rules have nothing to compare with:

| List | Content |
|---|---|
| `service_accounts` | Accounts of programs. They should never work at a counter. |
| `payment_applications` | Programs that read many customer records as their job |

A list can also be filled by rules. "Accounts after a change of the SIM card, for 48 hours" is a list with one rule, the field
`user` and 48 hours. An entry counts from the moment it was added. A comparison with the past therefore gives the same result again.

## Is the day complete?

**Payments → Complete days.** A source can lose a hundred records while its volume looks normal. So OriSOC compares:

1. the running numbers in `sequence`: which ones are missing?
2. the totals that the source states, in `day.closed` and `batch.closed`, in the head of a payment message, or entered by a
   person or a program with `POST /completeness/claims`
3. the fields that may not be empty

Choose **Watch a source**, with the time zone and the end of its business day. After the end and the time to wait, each day has a
state:

| State | Meaning |
|---|---|
| Complete | Numbers and totals agree |
| Does not match | Something is missing or too much. The page names the numbers. |
| No total to compare with | The source stated none |

It also counts what came twice, late, out of order, or from a clock that is ahead. The person who is responsible gets one message when a
day does not match, and one when it does again. Somebody can explain a difference. **It stays marked**, and the explanation has a name.

A field that is needed and suddenly missing is told too, with the rules that cannot work without it.

## Impossible travel

**Payments → Places.** One person signs in from Dhaka, and 40 minutes later from a place 7,000 km away. OriSOC needs to know where
addresses are, and brings no such table: load one from your address plan, or one that you have a license for.

```csv
network,country,city,latitude,longitude,accuracy_km,role
10.20.0.0/16,BD,Dhaka,23.81,90.41,20,trusted
203.0.113.0/24,BD,Chattogram,22.36,91.78,50,
198.51.100.0/24,,,,,,vpn
```

- `trusted`: your own network. People there are where the network is.
- `vpn`: an exit that says nothing about the place. It is never counted.
- A distance counts only after the accuracy of both places was taken off. Two places that are not known well enough give no alert.

## When too much arrives

`COLLECTOR_PRIORITY_SENDERS=10.20.0.0/16,10.30.0.5` names the senders that matter most. When the collector receives more than it can store,
it leaves out others first. Every line that is left out is counted for its sender, and the health of the platform shows it. Use TCP, or a program
with its own disk buffer such as Fluent Bit, for anything that may not be lost.

## Who sees what

| Need | Use |
|---|---|
| A team may see only some systems | [Limits on the logs](ACCESS_AND_EVIDENCE_GUIDE.md#limits-on-the-logs) |
| Cases about colleagues | [Compartments](ACCESS_AND_EVIDENCE_GUIDE.md#compartments) |
| Exports need two people | [Exports](ACCESS_AND_EVIDENCE_GUIDE.md#exports-with-a-second-person) |
| Rights for one night | [Rights for a time](ACCESS_AND_EVIDENCE_GUIDE.md#rights-for-a-time) |
| An order to keep evidence | [Holds](ACCESS_AND_EVIDENCE_GUIDE.md#holds) |

## Before you rely on it

- Compare a week of events with your own system, for each kind.
- Set amounts, numbers and times of every rule with your fraud team.
- Decide which classes of data may be in a log platform at all. OriSOC removes what it knows by name. A field with a name of its own, such as
  `info7`, is kept as it is.
- Your keys are in `.env` and in encrypted backups. There is no connection to a security module of the bank.
