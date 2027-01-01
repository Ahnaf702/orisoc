# API examples

`scripts/bank_example.py` does all of this against a running demo and checks the answers. Every person, account and amount is invented. The
full list of requests is in the [API documentation](API_DOCUMENTATION.md).

```sh
python3 scripts/bank_example.py http://127.0.0.1:8080      # with the demo users
```

The examples below use `curl`. Sign in first, or use a [token](ADMIN_GUIDE.md#sign-in) with only the rights that the program needs:

```sh
B=http://127.0.0.1:8080/api/v1
T=$(curl -s $B/auth/token -H 'Content-Type: application/json' \
  -d '{"email": "admin@example.com", "password": "orisoc-demo-password"}' | jq -r .access_token)
call() { curl -s -X "$1" "$B$2" -H "Authorization: Bearer $T" -H 'Content-Type: application/json' ${3:+-d "$3"}; }
```

## Send payments

```sh
KEY=$(call POST /sources '{"name": "Core banking", "transport": "http", "parser": "banking"}' | jq -r .key)
curl -s $B/logs -H "X-OriSOC-Key: $KEY" -H 'Idempotency-Key: 2027-01-03-part-1' -H 'Content-Type: application/json' -d '[
  {"bank_event": "payment.created",  "system": "core_banking", "time": "2027-01-03T04:15:00Z", "transaction": "T-0099",
   "user": "sohel", "initiator": "sohel", "amount": 4800000, "currency": "BDT", "sequence": 43, "business_date": "2027-01-03"},
  {"bank_event": "payment.approved", "system": "core_banking", "time": "2027-01-03T04:17:00Z", "transaction": "T-0099",
   "user": "sohel", "initiator": "sohel", "approver": "sohel", "amount": 4800000, "currency": "BDT", "sequence": 44,
   "business_date": "2027-01-03"}]'
```

```json
{"received": 2, "parsed": 2, "partial": 0, "unparsed": 0}
```

**The same `Idempotency-Key` again stores nothing twice**, also when your program does not know whether the first try arrived. Two payments of the same amount stay two payments.

## Say what the day should hold

```sh
call PUT  /completeness/plans  '{"source": "Core banking", "timezone": "Asia/Dhaka", "owner": "payments@example.com"}'
call POST /completeness/claims '{"source": "Core banking", "business_date": "2027-01-03", "records": 3, "first_number": 43, "last_number": 45}'
call POST /completeness/check  '{"source": "Core banking", "business_date": "2027-01-03"}' | jq '.[0] | {status, gaps: .figures.gaps}'
```

```json
{"status": "open", "gaps": [[45, 45]]}
```

Number 45 is missing. `open` becomes `mismatch` after the end of the business day.

## Fill a list

```sh
call POST /lists '{"name": "leavers", "description": "People who left", "hours": 2160}'
call POST /lists/leavers/entries '{"values": ["sohel"], "note": "HR-311"}'
call POST /logs/search '{"query": "action:logon user:@leavers", "range": {"start": "2027-01-03T00:00:00Z", "end": "2027-01-04T00:00:00Z"}}'
```

## Let a workflow write a draft

```sh
call POST /assistant/workflows/triage '{"alert": "ID-OF-AN-ALERT"}' | jq '{id, written_by: .content.written_by, facts: .content.facts, missing: .content.missing}'
call POST /assistant/drafts/ID/decision '{"status": "edited", "correction": "The branch knows about it."}'
```

Each fact names its evidence, and `.content.evidence` has the search behind it.

## Keep events

```sh
call POST /evidence/holds '{"name": "Order 12", "reference": "12/2027", "reason": "Order of the court of 3 January", "query": "user:sohel",
  "start": "2027-01-01T00:00:00Z", "end": "2027-02-01T00:00:00Z"}'
call POST /evidence/holds/ID/verify
```

## Ask for rights

```sh
call POST /access/elevations '{"permissions": ["detections:write"], "reason": "Tune the payment rules tonight", "ticket": "CHG-7", "minutes": 60}'
```

Somebody else decides with `POST /access/elevations/ID/decision` and `{"approve": true}`.

## Answers that you should expect

| Answer | Meaning |
|---|---|
| 403 `proof_required` | A change with wide effects needs a fresh sign-in. People only: tokens cannot do these. |
| 403 `forbidden` | The role does not allow it, or you would decide about yourself |
| 409 `approval_required` | An export that needs a second person. Ask with `POST /logs/export/requests`. |
| 409 `conflict` | Somebody changed it in between, or it was decided already. Read it again. |
| 429 | Too many requests. Wait as long as `Retry-After` says. |
| 502 `storage_error`, `outside_system_error` | The archive, service desk or Fleet did not answer as expected |
