# Troubleshooting

Start with `sudo vigitara verify`, or `./scripts/verify.sh` without Ansible. It names the part that does
not work. Logs are JSON, one object per line:

```sh
sudo vigitara logs --since 30m collector | grep -E 'ERROR|WARNING'
```

Error messages in the web app have a `request_id`. Search for it in the log of `backend`.

In the commands below, use `docker compose` instead of `sudo vigitara` if you installed without Ansible.

## Logs do not arrive

1. **Does the server receive them?** `sudo tcpdump -ni any port 514 or port 6514`. If nothing appears,
   look at the device, routing and firewalls in between.
2. **Does the network rule let them in?** `sudo iptables -vL VIGITARA -n`. If the DROP lines count up,
   add the sender's network to `vigitara_syslog_networks`.
3. **Does the collector see them?** Log sources, Services shows events a second. Unknown senders lists new
   addresses.
4. **Is the time wrong?** Search a longer period. A device whose clock is more than one hour ahead gets the
   time of arrival, and one that sends local time needs a time zone in its log source.

| Symptom | Cause and fix |
|---|---|
| All logs come from one address, such as 172.18.0.1 | Another container or NAT hides the sender. Send from the device itself. |
| HTTPS answers 401 | The key is wrong or replaced, or its source is off. Agents may drop such batches: Vector does. |
| HTTPS answers 413 | Send smaller batches, or raise `MAX_LOG_BODY_BYTES`. nginx allows 55 MB. |
| rsyslog reports "certificate name mismatch" | `StreamDriverPermittedPeers` has to be the name in the server's certificate |
| rsyslog on Ubuntu 22.04 warns "certificate file is not set" | Harmless. The client has no certificate of its own. |
| Some UDP messages are missing | Check `sysctl net.core.rmem_max` (33554432), or use TCP or TLS |
| Events have `parse_status` failed | The format is not known. Choose it in the log source, or [add it](CONNECTOR_CATALOG.md#add-a-format-of-your-own). |

## Inputs

| Symptom | Cause and fix |
|---|---|
| "There is no file ... in the folder secrets/default" | Put the password into that file. User 10001 has to be able to read it: `sudo chgrp 10001 FILE && sudo chmod 640 FILE`. |
| Kafka: no answer | The brokers announce names (`advertised.listeners`) that this server cannot resolve |
| SQL: nothing new arrives | The column that grows has to be larger in every new row, such as an id. A changed row is not read again. |
| Files: nothing is read | The folder is below `import/TENANT/` (`/var/lib/vigitara/import/` with Ansible), and the pattern is `*.log` by default |
| TAXII: 401 or 403 | The secret file holds the whole header value, for example `Basic dXNlcjpwdw==` |

## Response

| Symptom | Cause and fix |
|---|---|
| "Only a simulation is possible" | `RESPONSE_MODE` is `simulation`, or the webhook is not set. This is the default on purpose. |
| "Another person has to approve" | Somebody else with `response:approve` has to do it. See `RESPONSE_SELF_APPROVAL`. |
| "... is protected" | The target is on the list `RESPONSE_PROTECTED` |
| The firewall gets 404 for a block list | The address contains a secret that changes with `JWT_SECRET`. Copy it again from the page Response. |

## Alerts

| Symptom | Cause and fix |
|---|---|
| No alerts at all | Is the detector running? Is the rule on? Use "Test on the last 24 hours". |
| The test finds something, but there is no alert | The events are older than `DETECTION_BACKFILL_HOURS`, or an alert of the same group is closed and nothing new has happened since |
| A rule shows "Problem" | Point at it to read why. Often it takes too long: search for fewer events, or raise `DASHBOARD_MAX_EXECUTION_SECONDS`. |
| Too many alerts | Exclude harmless activity in the rule, for example `-src_ip:10.0.0.7`, or raise its number |
| No notifications | `sudo vigitara logs detector \| grep webhook`. The severity has to be at least `ALERT_WEBHOOK_MIN_SEVERITY`. |

## Threat intelligence and assistant

| Symptom | Cause and fix |
|---|---|
| "OpenCTI refused the token" | Wrong token, or its user has no read access |
| "OpenCTI could not be reached" | Name, port or certificate. For a private CA, set `OPENCTI_CA_FILE`. |
| OpenCTI syncs, but few indicators appear | Only plain STIX patterns with a score of at least `OPENCTI_MIN_SCORE` are used |
| "The limit per minute is reached" | The free VirusTotal key allows 4 a minute |
| "This is an internal value" | Private addresses and internal names are not sent out, on purpose |
| The assistant does not understand a question | The built-in translator knows a limited set. Use the examples, or [connect a model](AI_ENGINE_DOCUMENTATION.md#connect-a-language-model). |

## Installation and start

| Symptom | Cause and fix |
|---|---|
| "Create .env first" | Run `./scripts/init-env.sh` |
| "Missing in .env" | After an upgrade: `./scripts/init-env.sh --update` |
| Compose starts containers with other settings than in `.env` | Variables in your shell win over `.env`. Open a new shell. |
| `migrate` exits with `AUTHENTICATION_FAILED` | The volume was created with another administrator password. Restore the old `.env`, or delete all data with `docker compose down -v`. |
| `migrate` says that a file changed after it was applied | Applied migrations are fixed. Undo the edit and add a new file. |
| A port is in use | Change `HTTP_PORT`, `HTTPS_PORT` or `SYSLOG_PORT`. On port 514, look for a local rsyslog with `sudo ss -lnptu`. |
| The image build cannot download packages | See [Behind a company proxy](ANSIBLE_DEPLOYMENT.md#behind-a-company-proxy) |
| The browser warns about the certificate | It is self-signed. [Install your own](ANSIBLE_DEPLOYMENT.md#https). |
| Sign-in works, but the next page asks again | `COOKIE_SECURE=true` needs HTTPS |
| "Too many failed sign-ins" | Wait five minutes, or `LOGIN_WINDOW_SECONDS` |
| "Too many requests" from many people at once | They share one address. Raise the limits in `frontend/limits.conf`. |
| Collector: "cannot reach the central server" | The message ends with the reason: the name is not in DNS, the firewall of the central server does not list the collector, or the certificate has another name |
| You changed `vigitara_domain`, and the self-signed certificate has the old name | Remove `/etc/vigitara/certs/server.crt` and `server.key`, and run `playbooks/configure.yml` |
| Ansible: "This server is not prepared" | Run `playbooks/install.yml` before `deploy.yml` |
| An upgrade says that the earlier version runs again | The message names the step that failed. Look at `sudo vigitara logs --since 15m`. |
| A tenant stays "pending" | `sudo vigitara run --rm migrate` creates its databases |
| Grafana refuses the password | `GRAFANA_ADMIN_PASSWORD` only works on the first start. Reset it: `sudo vigitara exec grafana grafana cli admin reset-admin-password NEW`. |

## Slow, or out of memory

| Symptom | Cause and fix |
|---|---|
| "The query ran out of time" | Choose a shorter period. A search with a star in front reads everything. |
| ClickHouse restarts | Out of memory: `sudo dmesg \| grep -i oom`. Raise `CLICKHOUSE_MEMORY`, or add memory. |
| The disk is full | Shorten the retention of large sources, and tick "Also change events that are stored already". Space returns after ClickHouse's next merges. |
| The number of batches on disk grows | ClickHouse is down or too slow. Look at its log. |

## Business dashboards

| Symptom | Cause and fix |
|---|---|
| Dashboards are empty | Choose the 90d range. Sample data does not move forward with time. |
| All records are rejected as "older than the retention period" | Run `python3 scripts/make_sample_files.py`, or raise the retention under Data, Event schemas |

## Ask for help

Collect this first. It holds no passwords, but it can hold names and addresses from your logs, so read it
before you share it:

```sh
sudo vigitara verify > report.txt
sudo vigitara ps >> report.txt
sudo vigitara logs --since 1h | grep -E 'ERROR|WARNING' | tail -n 200 >> report.txt
```
