# Security

## Accounts and roles

| Database account | Rights |
|---|---|
| admin | Everything. Used by the `migrate` job only; the API never receives it. |
| `eventscope_rw` | Insert events and metadata, read, change `retention_days`. Cannot delete or alter anything else. |
| `eventscope_ro` | Read `analytics`, with time and memory limits |
| `eventscope_ai` | Read the columns in `app/ai/catalog.py`, read-only, with fixed limits and an hourly quota |

Passwords are hashed with Argon2. The web app uses an HttpOnly, SameSite=Strict cookie, and changes
also need a custom header against cross-site requests. A new role, a new password, a disabled account
or signing out ends sessions within 5 seconds. Failed sign-ins are limited per email and address.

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
4. **People are counted, not listed.** `user_id` and `session_id` only work inside distinct counts.

**Text in the data is data.** The SQL step sends no stored values to the model, so an instruction
hidden in an event cannot reach it. If you share aggregates, values are shortened, marked as
untrusted, and can only influence the wording of an explanation. The interface shows all text as text.

**What an external provider receives**

| Always | Only with `AI_SHARE_AGGREGATES=true` | Never |
|---|---|---|
| The question, after removing emails, keys and card-like numbers | Up to 50 rows of an aggregated result | Credentials |
| Definitions of the allowed tables, event names | | Individual events |
| Earlier questions in the conversation and their SQL | | Results with account ids |

Removal of secrets from questions is pattern matching and can miss some. Users should not type
confidential data into a question.

## Audit log

Sign-ins, denied access, questions with their SQL, exports, opened events, imports, and changes to
views, schemas and users. The API account can add records but not change or remove them. If a record
cannot be written, it goes to the application log at ERROR level instead, and the action still
succeeds. The database administrator can alter the log; copy it elsewhere if that matters to you.

## Known limits

- Rules that check before they write (unique email, last administrator) hold within one API process.
- The sign-in limit counts in the audit log. While that cannot be written, attempts are not counted.
- Aggregates over very small groups can still point to a person or an account.
- The per-minute question limit is approximate when requests arrive at the same moment.
- There is no malware scan or encryption at rest for the volume.

Report a vulnerability privately to the repository owner rather than in a public issue.
