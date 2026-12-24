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

Without `CLICKHOUSE_ADMIN_PASSWORD` the integration tests are skipped, not failed.

`python3 scripts/smoke_test.py` checks a running Compose stack from the outside.

## Run without containers

```sh
export CLICKHOUSE_RW_PASSWORD=rw CLICKHOUSE_RO_PASSWORD=ro CLICKHOUSE_AI_PASSWORD=ai
export JWT_SECRET=local-development-secret-0123456789 SEED_DEMO_USERS=true DEMO_PASSWORD=eventscope-demo
python -m app.cli.migrate && python -m app.cli.seed demo-telemetry
uvicorn app.main:create_app --factory --reload

cd ../frontend && npm run dev          # http://localhost:5173, proxies /api
```

## Common changes

**Migration.** Add `clickhouse/migrations/NNNN_name.sql`. ClickHouse DDL is not transactional, so
write statements that can be repeated (`IF NOT EXISTS`). Use `${ANALYTICS_DB}` and `${APP_DB}`.

**Metric.** Add it to `METRICS` in `app/services/semantic.py` with an expression for the raw table and
one for the rollup, and to the `Metric` type. Add it to the rollup agreement test.

**Column or function for the assistant.** Edit `app/ai/catalog.py`. The guard, the grants and the
prompt all follow from it. Run `python -m app.cli.migrate` to update the grants.

**AI provider.** Implement `LLMProvider` in `app/ai/providers.py` and register it in `create_provider`.

**Dependencies.** Edit `pyproject.toml`, then in `backend/`:

```sh
uv pip compile --universal --python-version 3.12 --generate-hashes pyproject.toml -o requirements.lock
uv pip compile --universal --python-version 3.12 --generate-hashes --extra dev pyproject.toml -o requirements-dev.lock
```
