# Development

You need Python 3.12, Node 24 and Docker. ClickHouse runs in a container.

```sh
docker compose -f docker-compose.test.yml up -d --wait     # ClickHouse on port 18123

cd backend
python3.12 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.lock

export CLICKHOUSE_PORT=18123 CLICKHOUSE_ADMIN_USER=ch_admin CLICKHOUSE_ADMIN_PASSWORD=test-only-password
```

## Checks

```sh
ruff check . && ruff format --check . && mypy
pytest tests/unit                      # no services needed
pytest                                 # also integration tests, in their own databases

cd ../frontend
npm ci
npm run lint && npm test && npm run build
```

```sh
cd ansible && ansible-lint --offline && ansible-playbook --syntax-check -i inventory.example.ini site.yml
```

Without `CLICKHOUSE_ADMIN_PASSWORD` the integration tests are skipped, not failed.

`python3 scripts/smoke_test.py` checks a running Compose stack from the outside.

## Run without containers

```sh
export CLICKHOUSE_RW_PASSWORD=rw CLICKHOUSE_RO_PASSWORD=ro CLICKHOUSE_AI_PASSWORD=ai CLICKHOUSE_INGEST_PASSWORD=in
export JWT_SECRET=local-development-secret-0123456789 SEED_DEMO_USERS=true DEMO_PASSWORD=eventscope-demo
export SPOOL_DIR=/tmp/spool SYSLOG_HOST=127.0.0.1
python -m app.cli.migrate && python -m app.cli.seed demo-telemetry soc-demo
uvicorn app.main:create_app --factory --reload
python -m app.siem.collector           # in a second terminal
python -m app.siem.detector            # in a third; --once runs the rules once

cd ../frontend && npm run dev          # http://localhost:5173, proxies /api
```

## Common changes

**Migration.** Add `clickhouse/migrations/NNNN_name.sql`. ClickHouse DDL is not transactional, so
write statements that can be repeated (`IF NOT EXISTS`). Use `${ANALYTICS_DB}` and `${APP_DB}`.

**Metric.** Add it to `METRICS` in `app/services/semantic.py` with an expression for the raw table and
one for the rollup, and to the `Metric` type. Add it to the rollup agreement test.

**Log format.** Add a class with `@register` in `app/siem/parsers/`. Use `patterns` from
`app/siem/patterns.py` instead of `re`, because strangers write the text. The parser with the most exact
`matches` has to be registered first; `json` and `syslog` are the last. Add its expected result to
`tests/unit/test_siem_parsers.py`, and a row to `docs/LOG_SOURCES.md`.

**Field of a security event.** Add it to `FIELDS` in `app/siem/schema.py`, and a column in a new migration.

**Detection rule.** Add it to `BUILTIN_RULES` in `app/siem/detections.py`, with a description, a response
and the MITRE technique, and to `docs/DETECTIONS.md`. Existing installations get it at the next start.
Never change the name of a rule: its id comes from it.

**Setting.** Add it to `app/core/config.py`, `docker-compose.yml`, `.env.example` and
`docs/CONFIGURATION.md`. A test compares them.

**Column or function for the assistant.** Edit `app/ai/catalog.py`. The guard, the grants and the
prompt all follow from it. Run `python -m app.cli.migrate` to update the grants.

**AI provider.** Implement `LLMProvider` in `app/ai/providers.py` and register it in `create_provider`.

**Dependencies.** Edit `pyproject.toml`, then in `backend/`:

```sh
uv pip compile --universal --python-version 3.12 --generate-hashes pyproject.toml -o requirements.lock
uv pip compile --universal --python-version 3.12 --generate-hashes --extra dev pyproject.toml -o requirements-dev.lock
```
