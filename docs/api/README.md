# The contract of the API

| File | What it is |
|---|---|
| [openapi.json](openapi.json), [openapi.yaml](openapi.yaml) | Every path, question and answer in OpenAPI 3.1. Made from the running routes, without an address, a key or data of an installation. |
| [COMPATIBILITY.md](COMPATIBILITY.md) | What is new since the release before, and what could break a program |
| [orisoc.collection.json](orisoc.collection.json) | For Postman, Insomnia, Bruno and Hoppscotch. Set `base_url` and `token` after the import. |
| [examples](examples) | A report with `curl`, a long search with Python, urgent alerts with JavaScript. A test runs all three against a real server. |
| [baseline-0.6.0.json](baseline-0.6.0.json), [allowed-breaks.yml](allowed-breaks.yml) | What the comparison uses |

`python -m tools.openapi_contract` in `backend/` writes these files, and CI fails when they are not what the code says.

**A production server does not show its contract.** `/api/openapi.json` and `/api/docs` answer only outside of production. Developers use the files here, which belong to the same release.

## What you can rely on

- Everything under `/api/v1` keeps working within version 1. New fields and new paths can come at any time, so a program passes over fields that it does not know.
- A change that could break a program stands in `COMPATIBILITY.md` with its reason. The old form stays for at least two releases and six months, and answers with the header `Deprecation` in that time. So far there is no such change.
- Errors have one form: `{"error": {"code", "message", "request_id"}}`. `code` is for programs and stays the same. `request_id` is in the audit log too.
- Lists have `limit`, or `page` and `page_size`. Changes of settings take the `version` that you saw, and answer 409 when somebody was faster.
- `POST /reporting/runs`, `POST /jobs`, `POST /logs` and the ingestion of events take an `Idempotency-Key`. The same key from the same account does a thing once.
- Long work answers 202 with a `Location`. Ask there for `status` and `progress`, and end it with `/cancel`.
- 429 and 503 can have `Retry-After`. Wait that long, and then a little more with each try.
- Webhooks that OriSOC takes are signed over the time and the content, and are good for five minutes and once. See [playbooks](../INCIDENT_RESPONSE_GUIDE.md).

## A program gets its own account

Make an API token for each program under **Admin → API tokens**, with only the rights that it needs, an owner and an end. A token can never approve anything, manage people or read restricted referrals. To change it
without a gap, make the new one, switch the program, and revoke the old one: that works within five seconds.

## Make a library for your language

```sh
npx @openapitools/openapi-generator-cli generate -i docs/api/openapi.yaml -g python -o orisoc-python     # or java, go, csharp, typescript-fetch
npx openapi-typescript docs/api/openapi.yaml -o orisoc.d.ts
```

Such libraries are not part of OriSOC and were not tested here.
