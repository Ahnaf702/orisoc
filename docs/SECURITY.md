# Security

## Accounts and roles

| Database account | Rights |
|---|---|
| admin | Everything. Used by the `migrate` job only; the API never receives it. |
| `eventscope_rw` | Insert events and metadata, read, change `retention_days`. Cannot delete or alter anything else. |
| `eventscope_ro` | Read `analytics`, with time and memory limits |
| `eventscope_ai` | Read the columns in `app/ai/catalog.py`, read-only, with fixed limits and an hourly quota |
| `eventscope_ingest` | Add security events. Read log sources, formats and indicators. The collector has no other account. |

Passwords are hashed with Argon2. The web app uses an HttpOnly, SameSite=Strict cookie, and changes
also need a custom header against cross-site requests. A new role, a new password, a disabled account
or signing out ends sessions within 5 seconds. Failed sign-ins are limited per email and address.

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

Values from logs never become part of a query's text. Searches turn them into parameters, and the links
from alerts quote them, so a user named `*` or `x" OR 1=1` stays a name.

## Threat intelligence

Only the looked-up value is sent, and never one from inside your network. See
[Integrations](INTEGRATIONS.md#virustotal). The keys are in the environment of `backend` and `detector`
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

### What an external provider receives

| Always | Only with `AI_SHARE_AGGREGATES=true` | Only with `AI_SHARE_ALERT_CONTEXT=true` | Never |
|---|---|---|---|
| The question, after removing emails, keys and card-like numbers | Up to 50 rows of an aggregated result | For an alert summary: counts, actions, times, rule names, public addresses, verdicts. Users, hosts, internal addresses and domains as `user_1`, `host_1` and so on. | Credentials |
| Definitions of the allowed tables, event names | | | Log lines and individual events |
| Earlier questions in the conversation and their SQL | | | Results that name users, hosts or addresses |

Removal of secrets from questions is pattern matching and can miss some. Users should not type
confidential data into a question.

## Audit log

Sign-ins, denied access, questions with their SQL, exports, opened events, look-ups, imports, and changes to
alerts, rules, log sources, formats, indicators, views, schemas and users. The API account can add records
but not change or remove them. If a record cannot be written, it goes to the application log at ERROR level
instead, and the action still succeeds. The database administrator can alter the log; copy it elsewhere if that matters to you.

## Known limits

- Everything runs on one server. Whoever has root there can change or delete the logs. If you need logs
  that nobody can change, send a copy to a second system.
- There is no second factor and no single sign-on.
- Rules that check before they write (unique email, last administrator) hold within one API process.
- The sign-in limit counts in the audit log. While that cannot be written, attempts are not counted.
- Aggregates over very small groups can still point to a person or an account.
- The per-minute question limit is approximate when requests arrive at the same moment.
- There is no malware scan or encryption at rest for the volume.

Report a vulnerability privately to the repository owner rather than in a public issue.
