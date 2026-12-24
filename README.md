# Eventscope

Self-hosted analytics on ClickHouse. Import business and application events, explore them in
dashboards, and ask questions in plain English. Every answer shows the SQL that produced it.

- **Import** JSON, NDJSON or CSV. Each record is checked against its event schema, and every
  rejected record is listed with its row number and reasons.
- **Dashboards** with time ranges, filters, trends, breakdowns, key figures, saved views and CSV export.
- **Event explorer** with filters, text search, sorting, paging and full event details.
- **Ask** turns questions into read-only ClickHouse SQL, explains the result, and asks back when a
  question is ambiguous. It works offline with a built-in mock provider.
- **Operations**: roles, audit log, JSON logs, query limits, versioned migrations.

Stack: Python 3.12, FastAPI, Pydantic, ClickHouse 26.8 LTS, React, TypeScript, Recharts, Docker Compose.

## Start

You need Docker with Compose v2 or newer, and about 4 GB of free memory.

```sh
./scripts/init-env.sh          # creates .env with random secrets
docker compose up -d --build
```

Without a POSIX shell, copy `.env.example` to `.env` instead. That is fine for a local trial only.

Open <http://127.0.0.1:8080>. The first start creates the schema and loads 60 days of synthetic
events, which takes up to a minute.

### Demo accounts

All three use the password in `DEMO_PASSWORD`, which is `eventscope-demo` by default.

| Email | Role | Can do |
|---|---|---|
| `viewer@example.com` | viewer | Dashboards and saved views |
| `analyst@example.com` | analyst | Also events, exports, Ask and imports |
| `admin@example.com` | admin | Also users, event schemas, sample data and the audit log |

These are public credentials. The API refuses to start with them when `APP_ENV=production`.

## Try it

**Ask.** The sample data contains a checkout incident six days before you loaded it.

- `Revenue per day in the last 30 days`
- `Error rate by service in the last 7 days`
- `Compare orders with the previous period`
- `Who are our top customers?` (asks how to rank them)
- `Delete all events` (refused)

**Import a file.** Sign in as analyst, open Data, and choose `sample_data/events_with_errors.csv`.
"Check only" validates without storing. If the files have become older than the retention period,
run `python3 scripts/make_sample_files.py` to refresh their dates.

**Use the API.** Interactive documentation is at <http://127.0.0.1:8080/api/docs> outside production.

```sh
TOKEN=$(curl -s http://127.0.0.1:8080/api/v1/auth/token \
  -H 'Content-Type: application/json' \
  -d '{"email":"analyst@example.com","password":"eventscope-demo"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

# Import a file. Sending the same file again changes nothing.
curl -s http://127.0.0.1:8080/api/v1/ingest/files \
  -H "Authorization: Bearer $TOKEN" -F file=@sample_data/events.csv

# Send events. Reuse the Idempotency-Key when you retry.
curl -s http://127.0.0.1:8080/api/v1/ingest/events \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: example-1' \
  -d "{\"events\":[{\"event_name\":\"feature_used\",\"timestamp\":\"$(date -u +%FT%TZ)\",
       \"source\":\"web-app\",\"user_id\":\"u1\",\"properties\":{\"feature\":\"export\"}}]}"

curl -s http://127.0.0.1:8080/api/v1/assistant/ask \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"question":"Top 5 countries by revenue in the last 30 days"}'
```

## Use a real language model

Set these in `.env`, then run `docker compose up -d` again.

| Provider | Settings |
|---|---|
| OpenAI-style API, hosted or local | `AI_PROVIDER=openai_compatible`, `AI_MODEL`, `AI_API_KEY`, and `AI_BASE_URL` unless it is OpenAI |
| Anthropic | `AI_PROVIDER=anthropic`, `AI_MODEL`, `AI_API_KEY` |

The provider receives the question, the definitions of the allowed tables, and earlier questions of
the conversation with their SQL. It never receives credentials or individual events. Results stay
on your server unless you set `AI_SHARE_AGGREGATES=true`. See [docs/SECURITY.md](docs/SECURITY.md).

## Production checklist

1. Set `APP_ENV=production`, `COOKIE_SECURE=true`, `SEED_DEMO_USERS=false`, `SEED_SAMPLE_DATA=false`.
   The API refuses to start with placeholder secrets.
2. Create the first administrator:
   `docker compose run --rm -it backend python -m app.cli.create_admin you@company.com "Your Name"`
3. Put a TLS proxy in front of port 8080, and set `HTTP_BIND` to the address that it uses.
   Audit records then show the proxy's address, unless you also trust its forwarded header in
   `frontend/nginx.conf`.
4. Back up the `clickhouse_data` volume, or use `BACKUP DATABASE`. This repository has no backup job.
5. Review the limits in `.env` against your data size.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Create .env first` | Run `./scripts/init-env.sh`. |
| `migrate` exits with `AUTHENTICATION_FAILED` | The volume was created with another admin password. Restore the old `.env`, or delete all data with `docker compose down -v`. |
| `migrate` says a file changed after it was applied | Applied migrations are fixed. Undo the edit and add a new file. |
| Port 8080 is in use | Set `HTTP_PORT` in `.env`. |
| Sign-in works but the next page asks again | `COOKIE_SECURE=true` needs HTTPS. |
| "Too many failed sign-ins" | Wait for `LOGIN_WINDOW_SECONDS` (5 minutes). |
| Dashboards are empty | Check `docker compose logs seed`, and choose the 90d range. Sample data does not move forward with time. |
| All records rejected as "older than the retention period" | Refresh the sample files, or raise the retention under Data, Event schemas. |
| "The query ran out of time" | Narrow the range, or raise the limits in `.env` and run `docker compose up -d`. |
| Image build cannot download packages behind a company proxy | Pass `PYTHON_IMAGE`, `NODE_IMAGE` and `HTTPS_PROXY` as build arguments, with base images that trust your CA. |

Logs are JSON: `docker compose logs backend`. Each error message in the app belongs to a
`request_id` that you can search for there.

## Documentation

- [Architecture](docs/ARCHITECTURE.md): diagram, repository structure, phases, decisions
- [Data model](docs/DATA_MODEL.md): tables, engines, partitions, materialized views, retention
- [Security](docs/SECURITY.md): roles, assistant safeguards, known limits
- [Development](docs/DEVELOPMENT.md): local setup, tests, migrations
- [Benchmark](docs/BENCHMARK.md): method and results

## License

Apache License 2.0, see [LICENSE](LICENSE).
