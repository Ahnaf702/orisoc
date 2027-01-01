# Onboard a log source

A checklist from "we have this device" to "its attacks raise alerts". It takes about half an hour for a known
product, and a day for an unknown one.

1. [Decide what you need](#1-decide-what-you-need)
2. [Choose the way](#2-choose-the-way)
3. [Connect it](#3-connect-it)
4. [Check the events](#4-check-the-events)
5. [Tune it](#5-tune-it)
6. [Watch it](#6-watch-it)

## 1. Decide what you need

Not every log is worth its disk space. Begin with the question that it answers:

| Connect first | It answers |
|---|---|
| Identity: Active Directory, Entra ID, Okta | Who signed in, from where, and who got new rights? |
| Edge: firewalls, VPN | What came in, what went out, what was blocked? |
| Endpoints: EDR alerts, Windows with process creation, Linux with auditd | What ran, and who started it? |
| Email gateway | Who got the message, and who clicked? |
| Cloud control planes: AWS, Azure, Google Cloud, Kubernetes | Who changed what? |
| DNS and proxy | Where did computers go? |

Under **Detections**, search for the name of the source, such as `windows`. The list shows which rules it feeds. Under
ATT&CK coverage you see what they find.

Write down for each source: owner, expected events per day, time zone of the device, how long to keep the logs, and
whether they hold personal data.

## 2. Choose the way

```mermaid
flowchart TB
    start{"What can the<br/>product do?"} -- "send syslog" --> tls{"over TLS?"}
    tls -- yes --> syslogtls["Syslog over TLS, port 6514"]
    tls -- no --> tcp["Syslog over TCP, or UDP as the last choice"]
    start -- "call an address" --> hook["Webhook or HTTP event collector"]
    start -- "has an API" --> api["Preset, or the input Web API"]
    start -- "writes files" --> agent["Fluent Bit, rsyslog, or the import folder"]
    start -- "writes to a database" --> sql["SQL input"]
    start -- "writes to a queue" --> queue["Kafka or NATS input"]
    start -- "nothing of this" --> snmp["SNMP polling, or network flows from the switch"]
```

The [vendor catalog](VENDOR_CATALOG.md) says which ways a product knows. Prefer ways that notice a loss: TLS and TCP
before UDP, an API with a position before a file that is overwritten.

## 3. Connect it

### With the guided way

![A new source](images/onboarding.png)

**New sources → Connect a source** asks for a name, the format, the way it comes, its senders, the time zone, the days to keep, and the fields that every record should have. Then:

1. **Look at the sample.** Paste real records without secrets. Nothing of them is stored. You see whether they can be read, whether the time is right, and for each field whether it has a value, is missing, was sent as unknown, is not valid or was hidden on purpose.
2. Correct the format or the setting of the product, and look again. Each check is kept.
3. **Put it into use.** You get the key once, when it comes by HTTPS. When something is still missing, write down why it may go on.
4. Watch the count of the first events on the same page.
5. **Take it back** when it is wrong. A new source is turned off, and one that was there before gets its old settings. Events that came in stay.

[Kit for parsers](PARSER_KIT.md) helps when no format fits, and the [compatibility matrix](COMPATIBILITY_MATRIX.md) says what to expect.

### By hand

Follow the [integration guide](INTEGRATION_GUIDE.md#connect-a-product). The commands for
[Linux, Windows, firewalls and clouds](CONNECTOR_CATALOG.md#connect-a-source) are in the connector catalog.

Settings that people forget:

- **Time zone.** Many devices write local time without saying so. A wrong zone puts events hours into the past or the
  future, and rules miss them.
- **The product.** Choose it from the catalog, so that the health page shows what it is.
- **Alert when silent.** An attacker who turns off logging looks like a quiet day. Set it to a few times the usual gap.
- **What the device logs at all.** Windows writes no process events by default, and firewalls often only log blocked
  traffic. The [Windows settings](CONNECTOR_CATALOG.md#windows) are in the catalog.

## 4. Check the events

Do something harmless that must appear: a wrong password, a blocked connection, a new test account.

| Search | Expect |
|---|---|
| `source_name:"HQ firewall"` | Events of the last minutes. If not, look at **Integrations, Problems**, and for syslog at "Unknown senders" under Log sources. |
| `source_name:"HQ firewall" parse_status:failed,partial` | Nothing, or only lines that you do not need |
| `source_name:"HQ firewall" user:testuser` | Your wrong password, with `action:logon outcome:failure` |

Open one event and compare it with the original record below it: is `user` the acting person, `src_ip` the origin,
`host` the right computer, and the time correct?

If fields are missing, choose the format in the source instead of "Recognize automatically". If that does not help,
[write a format](NORMALIZER_GUIDE.md#in-the-console) from three or four real lines.

Then test the detection: under Detections, open a rule for this source, and select **Test on the last 24 hours**.

## 5. Tune it

- **Too many events?** Drop or combine what nobody needs, with a [routing rule](CONNECTOR_CATALOG.md#routing). Dropped
  events are gone for rules too. Shorter retention for DNS or allowed connections saves more, and loses less.
- **Too many alerts?** Look at the alerts of the first week together with the owner. Exclude scanners, backup
  servers and service accounts in the rule: `-src_ip:10.0.0.7`. Do not turn a rule off because of one computer.
- **Assets.** Confirm the computers that were discovered, and give the important ones an owner and an importance. It
  raises the risk of their alerts.

## 6. Watch it

**Integrations, Health** shows each source with its events, delay and problems. Look at it once a day; silent sources
also raise an alert and lower the posture.

When a source is replaced, give the new one its own name and keep the old one until its logs have expired. Searches
and rules that name the source need the new name as well.
