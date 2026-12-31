# Release notes for OriSOC 0.5.0

**Release candidate with pending validation.** 31 December 2026. Everything below works in the project's own tests on one
machine. What only you can test is under [before you rely on it](#before-you-rely-on-it).

## What is new

| For | New |
|---|---|
| Signing in | [Second factor, single sign-on, emergency accounts, sessions, tokens](ADMIN_GUIDE.md#sign-in) |
| Hearing about it | [Messages by mail and webhook](ADMIN_GUIDE.md#messages), a [test event](ADMIN_GUIDE.md#the-test-event) through every stage, monitoring that sends [without OriSOC](ADMIN_GUIDE.md#problems-of-the-platform-itself), and [lost fields or silence](ADMIN_GUIDE.md#health-of-log-sources) of a source |
| Better rules | [Urgent rules](DETECTION_RULE_GUIDE.md#urgent-rules), [coverage of today](DETECTION_RULE_GUIDE.md#what-a-rule-can-see-now), [proposals with a second person](DETECTION_RULE_GUIDE.md#change-a-rule-with-a-second-pair-of-eyes), [part of Sigma](DETECTION_RULE_GUIDE.md#import-sigma-rules) |
| The assistant | [Names and free text stay inside](AI_INTEGRATION_GUIDE.md#names-and-free-text), [your runbooks as evidence](AI_INTEGRATION_GUIDE.md#knowledge-of-your-team), a [fixed set of questions](AI_INTEGRATION_GUIDE.md#compare-models) to compare models |
| Connecting | [SNMP version 3 traps](CONNECTOR_CATALOG.md#snmp-version-3-traps), [client certificates](INTEGRATION_GUIDE.md#any-rest-api), [lists of vulnerabilities](INCIDENT_RESPONSE_GUIDE.md#public-lists-of-vulnerabilities) |
| Proving it | [Service levels](INCIDENT_RESPONSE_GUIDE.md#times-and-service-levels), [evidence packages](INCIDENT_RESPONSE_GUIDE.md#evidence-packages), [controls](COMPLIANCE_GUIDE.md) |
| Failures | [Databases on two servers](HIGH_AVAILABILITY.md), optional |

## What stays as it was

ClickHouse holds the events and PostgreSQL the cases. The databases only get new tables and columns. Response actions are
still simulated. One server is still the default. **Everything new is off until somebody turns it on.** One thing changes by
itself: hosted language models no longer get free text, see [Upgrades](UPGRADING.md#from-04).

## Upgrade and way back

[Upgrades](UPGRADING.md#from-04) has the commands for both. With populated demo data, the upgrade kept every event, alert
and case, a second run changed nothing, and 0.4.0 started again with the same data.

## The long-term targets

| | Target | Now | Why not more |
|---|---|---|---|
| Detection rules | 800 | 315 | Each has tests that must pass. Rules without real samples would only look like more. |
| Normalizers | 200 | 123 | Real samples of the products are missing |
| Kinds of sources with a tested way in | 300 | 29 products tested with real software, 173 with limits, 263 through a shared format | No accounts and devices |

## Before you rely on it

These need things that this project does not have. Until they are done, call it a pilot:

- your identity provider, with an emergency account as the way out
- your mail server, up to a message that a person has read
- your devices and accounts. No commercial product was ever connected.
- your real log rate, for days
- for the cluster: three computers, and pulling the plug of one
- a language model of your choice, with the 24 questions and with your own
- a security test by somebody who did not build it

All gaps, one by one, are in the [capability matrix](CAPABILITY_MATRIX.md).
