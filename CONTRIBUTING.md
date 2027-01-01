# Contributing

Small, tested changes are welcome. One branch per change, a pull request, and green checks.

- Say in the commit message what changes for the user, and why.
- Nothing is called implemented without a test. If only a simulated system was used, the
  [feature matrix](docs/FEATURE_MATRIX.md) says so.
- Never commit secrets, real logs, or names and addresses of a real organization. Use the
  documentation addresses 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24, and `example.com`.
- Text of the assistant never starts an action, SQL from a model never runs without the guard, and nothing reads the
  data of another tenant. Tests watch all three.
- Report a vulnerability privately to the owner of the repository.

## Set up

You need Python 3.12, Node 24 and Docker. The databases run in containers.

```sh
docker compose -f docker-compose.test.yml up -d --wait     # ClickHouse on port 18123, PostgreSQL on 15432

cd backend
python3.12 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.lock

export CLICKHOUSE_PORT=18123 CLICKHOUSE_ADMIN_USER=ch_admin CLICKHOUSE_ADMIN_PASSWORD=test-only-password
export POSTGRES_PORT=15432 POSTGRES_ADMIN_USER=orisoc_owner POSTGRES_ADMIN_PASSWORD=test-only-password
```

## Checks

```sh
ruff check . && ruff format --check . && mypy
python -m app.siem.rulebook             # every rule and its tests
python -m app.siem.profiles && python -m app.siem.catalog
python -m tools.generate_docs --check   # API reference, rule and vendor catalog
pytest tests/unit                      # no services needed
pytest                                 # also integration tests, in their own databases

cd ../frontend
npm ci
npm run lint && npm test && npm run build
```

```sh
cd ansible && ansible-lint --offline && ansible-playbook --syntax-check -i inventory/hosts.ini playbooks/*.yml
```

Without `CLICKHOUSE_ADMIN_PASSWORD` the integration tests are skipped, not failed. The tests with Kafka, NATS and
VMware's simulator need more containers:

```sh
docker compose -f docker-compose.test.yml --profile inputs up -d --wait
TEST_INPUT_SERVERS=1 pytest tests/integration/test_queues.py
docker compose -f docker-compose.test.yml --profile databases --profile outside up -d --wait      # MariaDB, CockroachDB, Firebird, SNMP
TEST_DATABASES=1 pytest tests/integration/test_databases.py
```

`python3 scripts/smoke_test.py` and `python3 scripts/demo_incident.py` check a running Compose stack from the
outside.

## Run without containers

```sh
export CLICKHOUSE_RW_PASSWORD=rw CLICKHOUSE_RO_PASSWORD=ro CLICKHOUSE_AI_PASSWORD=ai CLICKHOUSE_INGEST_PASSWORD=in
export POSTGRES_APP_PASSWORD=app
export JWT_SECRET=local-development-secret-0123456789 SEED_DEMO_USERS=true DEMO_PASSWORD=orisoc-demo-password
export SPOOL_DIR=/tmp/spool SYSLOG_HOST=127.0.0.1
python -m app.cli.migrate && python -m app.cli.seed demo-telemetry soc-demo
uvicorn app.main:create_app --factory --reload
python -m app.siem.collector           # in a second terminal
python -m app.siem.detector            # in a third; --once runs the rules once
python -m app.siem.inputs              # in a fourth, for inputs and connection tests

cd ../frontend && npm run dev          # http://localhost:5173, proxies /api
```

## Common changes

**Migration.** Add `clickhouse/migrations/NNNN_name.sql` or `postgres/migrations/NNNN_name.sql`. Only add tables and
columns, because an upgrade that fails goes back to the earlier version. ClickHouse DDL is not transactional, so
write statements that can be repeated (`IF NOT EXISTS`). A new table in PostgreSQL needs a tenant column and a policy. Use `${ANALYTICS_DB}` and `${APP_DB}`.

**Metric.** Add it to `METRICS` in `app/services/semantic.py` with an expression for the raw table and
one for the rollup, and to the `Metric` type. Add it to the rollup agreement test.

**Integration.** Add a line to `integrations/catalog.csv`, and a preset to `integrations/presets.yml` when the product has
an API. Be honest in `support` and `verified`. Run `python -m app.siem.catalog`, and generate the documents.

**Log format.** First try a profile in `normalizers/`, which needs no Python. The
[normalizer guide](docs/NORMALIZER_GUIDE.md) shows it. For anything else, add a class with `@register` in `app/siem/parsers/`. Use `patterns` from
`app/siem/patterns.py` instead of `re`, because strangers write the text. The parser with the most exact
`matches` has to be registered first; `json` and `syslog` are the last. Add its expected result to
`tests/unit/test_siem_parsers.py`, and a row to `docs/CONNECTOR_CATALOG.md`. Raise its `version` when the same line gives other fields than before.

**Input.** Add a class with `@register` in `app/siem/inputs/`, with a settings model and `fetch`, a test, and a
row to the same document. The form in the web app follows from the settings.

**Field of a security event.** Add it to `FIELDS` in `app/siem/schema.py`, and a column in a new migration.

**Detection rule.** Add it to a file in `rules/`, as the
[rule guide](docs/DETECTION_RULE_GUIDE.md#add-a-rule-to-the-library) shows. Existing installations get it at the
next start.

**Endpoint.** Every route takes `Depends(require("..."))`, and changes write to the audit log. Then run
`python -m tools.generate_docs`.

**Setting.** Add it to `app/core/config.py`, `docker-compose.yml`, `.env.example` and
`docs/CONFIGURATION.md`. Ansible passes on every setting of `.env.example`. A test compares them.

**Column or function for the assistant.** Edit `app/ai/catalog.py`. The guard, the grants and the
prompt all follow from it. Run `python -m app.cli.migrate` to update the grants.

**Tool of the assistant.** Add a method with `@tool` in `app/ai/soc/`, with the permissions that it needs, and a rule in
`router.py` that chooses it. A tool only reads. Add a question to `tests/unit/test_soc_assistant.py`.

**Interface of a language model.** Add a class in `app/ai/providers.py`, and return it from `open_provider`. Only
`app/ai/gateway.py` may use it, and a test checks that.

**Dependencies.** Edit `pyproject.toml`, then in `backend/`:

```sh
uv pip compile --universal --python-version 3.12 --generate-hashes pyproject.toml -o requirements.lock
uv pip compile --universal --python-version 3.12 --generate-hashes --extra dev pyproject.toml -o requirements-dev.lock
```
