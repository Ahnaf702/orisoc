# Configuration

Settings are environment variables. `.env.example` lists all of them with comments.

| Installation | Where to change them |
|---|---|
| Ansible | `orisoc_settings` in `inventory/group_vars/local.yml`, and secrets under `orisoc_secret_settings` in `vault.yml`. Then run `playbooks/configure.yml`. Values that you do not list there can also be changed in `/etc/orisoc/orisoc.env`, followed by `sudo orisoc up -d`. |
| Compose | `.env`, then `docker compose up -d` |

Log sources, inputs, routing, rules, formats, indicators, assets, users, roles and tenants are not settings.
They are changed in the web app and stored in the databases.

## Application

| Setting | Default | Meaning |
|---|---|---|
| `APP_ENV` | development | `production` refuses placeholder secrets, demo accounts and insecure cookies, and hides the API documentation |
| `LOG_LEVEL` | INFO | DEBUG, INFO, WARNING or ERROR |
| `HTTP_BIND`, `HTTP_PORT` | 127.0.0.1, 8080 | Address and port of the web app |
| `HTTPS_PORT` | 443 | With `docker-compose.tls.yml` |
| `COMPOSE_FILE` | docker-compose.yml | Add `:docker-compose.tls.yml` for HTTPS, `:docker-compose.remote.yml` for collectors on other servers, `:docker-compose.cold-s3.yml` or `:docker-compose.cold-local.yml` for cold storage |
| `PUBLIC_URL` | http://127.0.0.1:8080 | Address in notifications |
| `JWT_SECRET` | random | At least 32 characters. A new value signs everybody out. |
| `ACCESS_TOKEN_MINUTES` | 480 | Length of a session |
| `COOKIE_SECURE` | false | Must be true with HTTPS |
| `LOGIN_MAX_FAILURES`, `LOGIN_WINDOW_SECONDS` | 10, 300 | Failed sign-ins before a pause |
| `SEED_DEMO_USERS`, `DEMO_PASSWORD`, `SEED_SAMPLE_DATA` | true in `.env.example` | Demo accounts and data |
| `MAX_UPLOAD_BYTES` | 50 MB | Import of business events. nginx allows 55 MB. |

## Databases

| Setting | Default | Meaning |
|---|---|---|
| `CLICKHOUSE_ADMIN_USER`, `CLICKHOUSE_ADMIN_PASSWORD` | ch_admin, random | Used by migrations, backup and restore only |
| `CLICKHOUSE_RW_PASSWORD`, `CLICKHOUSE_RO_PASSWORD`, `CLICKHOUSE_AI_PASSWORD`, `CLICKHOUSE_INGEST_PASSWORD` | random | The four accounts of the services. To change one, edit it and start again; the migration job sets it. |
| `CLICKHOUSE_MEMORY` | 4g | Memory limit of the container. About half of the server's memory. |
| `DASHBOARD_MAX_EXECUTION_SECONDS`, `DASHBOARD_MAX_MEMORY_BYTES` | 15, 2 GB | Limits for screens, log search and detection rules |
| `AI_MAX_EXECUTION_SECONDS`, `AI_MAX_ROWS_TO_READ`, `AI_MAX_MEMORY_BYTES`, `AI_MAX_RESULT_ROWS`, `AI_MAX_QUERIES_PER_HOUR` | 10, 50 million, 1 GB, 1000, 2000 | Limits for the assistant |

| `CLICKHOUSE_BIND`, `CLICKHOUSE_TLS_PORT` | empty, 8443 | With `docker-compose.remote.yml`: the internal address and port for [remote collectors](DEPLOYMENT_GUIDE.md#remote-collectors-with-ansible) |
| `POSTGRES_ADMIN_USER`, `POSTGRES_ADMIN_PASSWORD` | orisoc_owner, random | Used by migrations, backup and restore only |
| `POSTGRES_APP_PASSWORD` | random | The account of the services |
| `POSTGRES_MEMORY` | 1g | Memory limit of the container |
| `CLICKHOUSE_HOSTS`, `POSTGRES_HOSTS`, `HA_NETWORK` | see the file | Only with `docker-compose.cluster.yml`, for [databases on two servers](HIGH_AVAILABILITY.md) |

The passwords of the two administrators cannot be changed by editing the file, because the databases set
them only when their volume is new.

## Cold storage

See the [deployment guide](DEPLOYMENT_GUIDE.md#cold-storage).

| Setting | Default | Meaning |
|---|---|---|
| `COLD_STORAGE_AFTER_DAYS` | 0 | Events move after this many days. 0: never. |
| `COLD_S3_ENDPOINT` | empty | Address of the bucket and folder, with / at the end |
| `COLD_S3_ACCESS_KEY`, `COLD_S3_SECRET_KEY`, `COLD_S3_REGION` | empty, empty, us-east-1 | Access to it |
| `COLD_DIR` | empty | With `docker-compose.cold-local.yml`: a folder on a second disk that user 101 can write to |

## Log collection

| Setting | Default | Meaning |
|---|---|---|
| `SYSLOG_BIND`, `SYSLOG_PORT`, `SYSLOG_TLS_PORT` | 127.0.0.1, 5514, 6514 | Address and ports on the server. Ansible uses 0.0.0.0, 514 and 6514. |
| `FLOW_PORT`, `SFLOW_PORT`, `SNMP_TRAP_PORT` | 2055, 6343, 5162 | UDP ports for NetFlow and IPFIX, sFlow, and SNMP traps. Ansible uses 162 for traps. |
| `SNMP_V3_TRAP_PORT` | 5163 | UDP port for the input [SNMP version 3 traps](CONNECTOR_CATALOG.md#inputs) |
| `INPUT_SECRETS_DIR` | ./secrets | A folder per tenant, with a file for each password that an [input](CONNECTOR_CATALOG.md#inputs) uses |
| `IMPORT_DIR` | ./import | A folder per tenant, with files that the input "Files in a folder" reads |
| `CREDENTIALS_KEY` | made by init-env.sh | Encrypts passwords and tokens that were typed in the console, for inputs, webhooks and AI providers. Keep a copy outside the server: with another key, they have to be typed again. It is not in the database, and not in a backup unless `orisoc_backup_settings` is on. |
| `DATA_TOKEN_KEY` | made by init-env.sh | Turns references of payments, accounts, cards and customers into tokens before they are stored, see [BANKING_GUIDE.md](BANKING_GUIDE.md). All servers need the same key. With another key, new tokens do not match old ones. Without one, the references are removed. |
| `MASK_CARD_NUMBERS` | false | true looks for card numbers in every log source and stores a token with the last four digits. Payment sources are always cleaned. |
| `COLLECTOR_PRIORITY_SENDERS` | empty | Addresses and networks, separated by commas, whose events go first when more arrives than can be stored |
| `PLUGINS_DIR` | ./plugins | Python files with [connectors or formats of your own](NORMALIZER_GUIDE.md#plugins). Only the administrator of the server can put files there. |
| `CERTS_DIR` | ./certs | Folder that the containers see as `/certs` |
| `SYSLOG_TLS_CERT`, `SYSLOG_TLS_KEY` | empty | TLS starts when both are set |
| `SYSLOG_TLS_CLIENT_CA` | empty | Senders then need a certificate from this CA |
| `COLLECTOR_ACCEPT_UNKNOWN` | true | false refuses senders that no log source lists |
| `COLLECTOR_BATCH_ROWS`, `COLLECTOR_FLUSH_SECONDS` | 5000, 1 | A batch is stored when it is full or this old |
| `COLLECTOR_MAX_BUFFER` | 100000 | Events in memory. TCP senders are slowed down at 80%, UDP is dropped at 100%. |
| `SPOOL_MAX_BYTES` | 1 GB | Disk space for logs that wait while ClickHouse is down |
| `SIEM_RETENTION_DAYS` | 90 | For events without a log source. Each source has its own setting. |
| `MAX_LOG_BODY_BYTES` | 20 MB | Largest HTTPS request, also after unpacking |

## Detection and notifications

| Setting | Default | Meaning |
|---|---|---|
| `DETECTION_INTERVAL_SECONDS` | 60 | Time between two runs |
| `DETECTION_URGENT_SECONDS` | 10 | The same for [urgent rules](DETECTION_RULE_GUIDE.md#urgent-rules) |
| `DETECTION_LATENESS_SECONDS` | 300 | Each run looks this much further back |
| `DETECTION_BACKFILL_HOURS` | 24 | How far back rules look after a start, and for late logs |
| `ALERT_WEBHOOK_URL`, `ALERT_WEBHOOK_MIN_SEVERITY` | empty, high | See [Notifications](THREAT_INTELLIGENCE_GUIDE.md#notifications) |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_CA_FILE` | empty, 587, starttls | The mail server for [messages](ADMIN_GUIDE.md#messages). `SMTP_SECURITY` is `starttls`, `tls` or `none`. |
| `SMTP_ALLOWED_DOMAINS` | empty | With commas. Mail goes only to these domains. |
| `CANARY_MINUTES`, `CANARY_CHANNEL` | 0, empty | The [test event](ADMIN_GUIDE.md#the-test-event) that takes the whole way of a real one, and the channel that has to accept a message about it |
| `BEHAVIOR_INTERVAL_MINUTES`, `BEHAVIOR_HISTORY_DAYS` | 60, 21 | How often, and with how many days, [behavior](AI_ENGINE_DOCUMENTATION.md#behavior-analysis) is compared |
| `BEHAVIOR_ALERT_SCORE` | 80 | Daily risk from which unusual behavior raises an alert. 101: never. |

## Response actions

See the [incident response guide](INCIDENT_RESPONSE_GUIDE.md#response-actions).

| Setting | Default | Meaning |
|---|---|---|
| `RESPONSE_MODE` | simulation | `simulation` changes nothing anywhere. `live` allows real actions after an approval. |
| `RESPONSE_WEBHOOK_URL`, `RESPONSE_WEBHOOK_SECRET` | empty | The system that carries out live actions, and the secret for the signature |
| `RESPONSE_SELF_APPROVAL` | false | true: people may approve what they asked for |
| `RESPONSE_APPROVAL_HOURS` | 24 | After this time, a request expires |
| `RESPONSE_PROTECTED` | empty | Addresses, networks, domains, hosts and users that no action may touch |
| `RESPONSE_APPROVED_PROGRAMS` | empty | Programs that "Run an approved program" may name |

## Threat intelligence

| Setting | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN`, `OPENCTI_CA_FILE` | empty | See [OpenCTI](THREAT_INTELLIGENCE_GUIDE.md#opencti) |
| `OPENCTI_SYNC_MINUTES`, `OPENCTI_MIN_SCORE`, `OPENCTI_MAX_INDICATORS` | 60, 50, 200000 | What is copied, and how often |
| `VIRUSTOTAL_API_KEY`, `VIRUSTOTAL_REQUESTS_PER_MINUTE`, `VIRUSTOTAL_REQUESTS_PER_DAY` | empty, 4, 500 | See [VirusTotal](THREAT_INTELLIGENCE_GUIDE.md#virustotal) |
| `CVE_FEED_URL`, `CVE_API_KEY`, `CVE_FEED_HOURS` | empty, empty, 6 | A [list of vulnerabilities](INCIDENT_RESPONSE_GUIDE.md#public-lists-of-vulnerabilities) in the NVD format 2.0, and how often to ask for changes |
| `EXPLOITED_FEED_URL` | empty | The list of vulnerabilities that attackers are known to use |
| `INTEL_CACHE_HOURS` | 24 | How long an answer is used again |
| `INTEL_AUTO_ENRICH` | false | Look up new high and critical alerts |
| `INTEL_INTERNAL_DOMAINS` | local,lan,internal,corp,home.arpa | Never sent to outside services |

## Assistant

| Setting | Default | Meaning |
|---|---|---|
| `AI_PROVIDER` | mock | `mock`, `openai_compatible` or `anthropic`. Providers that are added in the console are asked before this one. |
| `AI_MODEL`, `AI_BASE_URL`, `AI_API_KEY` | empty | The model |
| `AI_IS_LOCAL` | false | true: the model runs inside the organization, and gets everything that an answer needs |
| `AI_TIMEOUT_SECONDS` | 60 | How long to wait for an answer |
| `AI_REQUESTS_PER_MINUTE` | 20 | Questions per user |
| `AI_SHARE_AGGREGATES` | false | A hosted model gets small totals without names |
| `AI_SHARE_ALERT_CONTEXT` | false | It gets summaries of alerts and cases, without internal names |
| `AI_SHARE_EVENTS` | false | It gets fields of single events, without internal names |
| `LOCAL_AI_MODEL`, `LOCAL_AI_DIR`, `LOCAL_AI_CONTEXT`, `LOCAL_AI_MEMORY` | empty, ./models, 16384, 8g | For [a model on this server](AI_INTEGRATION_GUIDE.md#a-model-on-this-server) with `docker-compose.local-ai.yml` |

The three `AI_SHARE_` settings count until somebody saves a policy under AI settings. From then on, the
[policy](AI_INTEGRATION_GUIDE.md#the-policy) of the tenant counts.

## Monitoring and backup

| Setting | Default | Meaning |
|---|---|---|
| `COMPOSE_PROFILES` | empty | `monitoring` starts Prometheus, Alertmanager and Grafana |
| `GRAFANA_BIND`, `GRAFANA_PORT` | 127.0.0.1, 3000 | Where Grafana listens |
| `GRAFANA_ADMIN_PASSWORD` | random | Password of its user `admin`, used on the first start |
| `MONITORING_EMAIL_TO`, `MONITORING_WEBHOOK_URL` | empty | Where Alertmanager sends [problems of the platform](ADMIN_GUIDE.md#problems-of-the-platform-itself) |
| `MONITORING_HEARTBEAT_URL` | empty | An address outside that is called every minute. It notices when the whole server is gone. |
| `METRICS_DAYS` | 30 | How long Prometheus keeps figures |
| `BACKUP_PASSPHRASE_FILE` | empty | A file with the passphrase for [encrypted backups](BACKUP_RESTORE.md#the-passphrase). Ansible sets it. |
