# Security hardening

- [Checklist](#checklist)
- [Accounts and roles](#accounts-and-roles)
- [Tenants](#tenants)
- [Log collection](#log-collection)
- [Response actions](#response-actions)
- [Threat intelligence](#threat-intelligence)
- [Assistant](#assistant)
- [Containers and network](#containers-and-network)
- [Audit](#audit)
- [Known limits](#known-limits)

## Checklist

The Ansible installation does the first group by itself.

| Done by Ansible | Do it yourself |
|---|---|
| HTTPS only, secure cookies, `APP_ENV=production` | [Install a real certificate](ANSIBLE_DEPLOYMENT.md#https) |
| Random secrets, readable for root only | Limit `vigitara_web_networks` to your analysts |
| No demo accounts | Delete `/etc/vigitara/admin-password` after the first sign-in |
| Syslog only from private networks | List your real networks in `vigitara_syslog_networks` |
| Encrypted backups every night | Keep the passphrase and the backups [somewhere else](BACKUP_RESTORE.md#the-passphrase) |
| No database port to the outside | Put a VPN or a proxy with a second factor in front of the web app |
| Response actions simulated | Fill `RESPONSE_PROTECTED` before you turn on live actions |
| | Give each person an account with the smallest role that works |
| | Use syslog over TLS where it matters |
| | Turn on `unattended-upgrades` on the server, and upgrade Vigitara every month |

## Accounts and roles

| Database account | Rights |
|---|---|
| admin | Everything. Used by the `migrate` job only; the API never receives it. |
| `vigitara_rw` | Insert events and metadata, read, change `retention_days`. Cannot delete or alter anything else. |
| `vigitara_ro` | Read `analytics`, with time and memory limits |
| `vigitara_ai` | Read the columns in `app/ai/catalog.py`, read-only, with fixed limits and an hourly quota |
| `vigitara_ingest` | Add security events. Read log sources, formats and indicators. The collector has no other account. |

Each tenant has its own four `vigitara_` accounts. PostgreSQL has two: the owner for migrations and
backups, and an account for the application that cannot change tables, turn off row-level security, or
change the audit of response actions.

**People** have one of three built-in roles, or a [role of your own](ADMIN_GUIDE.md#roles) made of 30
permissions. Nobody can create a role or a user with more rights than their own.

Passwords are hashed with Argon2. The web app uses an HttpOnly, SameSite=Strict cookie, and changes
also need a custom header against cross-site requests. A new role, a new password, a disabled account
or signing out ends sessions within 5 seconds. Failed sign-ins are limited per email and address, and nginx
limits every address to 2 sign-ins and 50 other requests a second.

## Tenants

- Every tenant has its own databases in ClickHouse, and accounts that can open only these.
- In PostgreSQL, every row belongs to a tenant, and the database itself hides the rows of the others.
- The tenant of a request comes from the signed-in user. Only administrators of the first tenant can name
  another one, and that is recorded in the audit log of the tenant that they open.
- Integration tests ask for the events, alerts, cases, assets, reports and users of another tenant in every
  way that the API offers, and connect with the database accounts directly.

All tenants share the same processes and the same server. If a customer needs separate hardware, install a
second Vigitara.

## Log collection

Everybody who can reach the collector can send it text, so logs are hostile input.

- The collector runs without privileges, with a read-only file system, on its own network. If it is taken
  over, its account cannot read events, users or alerts, and cannot delete anything.
- No line can keep a parser busy. Text over 600 characters, and every format that administrators add, runs
  on RE2, whose time grows only with the length of the text. A test tries hostile lines on every parser.
- Message size, number of fields, connections, memory and disk use have limits.
- Unpacked HTTPS requests are limited too, against small files that unpack to gigabytes.
- **Senders of plain syslog can lie.** The address of a UDP packet can be forged, and TCP proves the
  address but not the computer. Use TLS with client certificates (`SYSLOG_TLS_CLIENT_CA`) where it matters.
  With HTTPS, the key identifies the source.
- Log text can hold passwords that somebody typed in the wrong field. Analysts can read them.
- Keys of log sources are stored as hashes and shown once.

- XML with a document type is not opened, because it could read files or grow without end.

Values from logs never become part of a query's text. Searches turn them into parameters, and the links
from alerts quote them, so a user named `*` or `x" OR 1=1` stays a name.

## Response actions

- Simulation is the default, and `RESPONSE_MODE` can only be changed on the server.
- Live actions need a permission, a valid target that is not protected, and the approval of a second person.
- Targets and parameters are checked against strict patterns. Vigitara never builds a shell command.
- The record is a chain of hashes that a trigger protects against changes.
- **No text of the assistant can start an action.** The code that writes text does not know the module that
  carries actions out, and `tests/unit/test_ai_boundary.py` checks it.

Details are in the [incident response guide](INCIDENT_RESPONSE_GUIDE.md#response-actions).

## Threat intelligence

Only the looked-up value is sent, and never one from inside your network. See
[VirusTotal](THREAT_INTELLIGENCE_GUIDE.md#virustotal). The keys are in the environment of `backend` and `detector`
only, are never logged, and are not shown in the web app.

## Assistant

The model's SQL is treated as untrusted input. Independent layers:

1. **Guard** (`app/ai/sql_guard.py`). One SELECT, listed tables, columns and functions only. No table
   functions, `SETTINGS`, `FORMAT`, `SELECT *` or lambdas. A row limit is always set. What runs is
   rendered from the checked syntax tree, not the model's text.
2. **Grants.** The account can only read the catalog's columns, so `message`, `properties` and the
   `app` database stay out of reach even if the guard had a gap. Tests run hostile SQL directly as
   this account.
3. **Limits in ClickHouse.** `readonly=1`, time, rows read, memory, result size, threads, concurrency
   and an hourly quota. A query cannot raise them.
4. **Customers are counted, not listed.** In business events, `user_id` and `session_id` only work inside
   distinct counts. Security data is different: naming the user, host or address is the point of a search.
   The assistant can return them to analysts, who can see them under Logs anyway. The original log text and
   command lines are not available to it.

**Text in the data is data.** The SQL step sends no stored values to the model, so an instruction
hidden in an event cannot reach it. If you share aggregates, values are shortened, marked as
untrusted, and can only influence the wording of an explanation. The interface shows all text as text.

What an external model receives, and what it never does, is in the
[AI engine documentation](AI_ENGINE_DOCUMENTATION.md#what-a-provider-receives). Removal of secrets from
questions is pattern matching and can miss some, so do not type confidential data into a question.

## Containers and network

| Protection | How |
|---|---|
| No root | Every process runs as an ordinary user, without capabilities and without a way to gain rights |
| Read-only | The file systems of `backend`, `detector`, `collector`, `inputs` and `frontend` cannot be written |
| Separate networks | The databases are on an internal network without a route out. The collector cannot reach the web app. |
| Published ports | Only what the [table of ports](DEPLOYMENT_GUIDE.md#ports) lists. By default, everything listens on 127.0.0.1. |
| Web app | A strict content security policy. Nothing is loaded from other servers. |
| Versions | Python and npm packages are fixed with hashes. CI checks them, and the two images that this project builds, for known vulnerabilities. |
| Secrets | In one file for root, never in the image, the database or a log. Inputs name files, not passwords. |

## Audit

Sign-ins, denied access, questions with their SQL, exports, opened events, look-ups, imports, response
actions, and changes to alerts, cases, assets, rules, log sources, inputs, routing, formats, indicators,
reports, users, roles and tenants. The API account can add records
but not change or remove them. If a record cannot be written, it goes to the application log at ERROR level
instead, and the action still succeeds. The database administrator can alter the log; copy it elsewhere if that matters to you.

## Known limits

- Everything runs on one server. Whoever has root there can change or delete the logs. If you need logs
  that nobody can change, send a copy to a second system.
- There is no second factor and no single sign-on.
- Users are in ClickHouse, which has no unique constraints. Checks such as "this email is new" hold within
  one API process, so create users with one `backend` running at a time.
- The addresses of block lists contain a secret instead of a password, because firewalls cannot sign in.
- The sign-in limit counts in the audit log. While that cannot be written, attempts are not counted.
- Aggregates over very small groups can still point to a person or an account.
- The per-minute question limit is approximate when requests arrive at the same moment.
- There is no malware scan, and the volumes are not encrypted. Use an encrypted disk (LUKS) if you need that.

Report a vulnerability privately to the repository owner rather than in a public issue.
