# Troubleshooting

Start with `sudo orisoc verify`, or `./scripts/verify.sh` without Ansible. It names the part that does
not work. Logs are JSON, one object per line:

```sh
sudo orisoc logs --since 30m collector | grep -E 'ERROR|WARNING'
```

Error messages in the web app have a `request_id`. Search for it in the log of `backend`.

In the commands below, use `docker compose` instead of `sudo orisoc` if you installed without Ansible.

## Logs do not arrive

1. **Does the server receive them?** `sudo tcpdump -ni any port 514 or port 6514`. If nothing appears,
   look at the device, routing and firewalls in between.
2. **Does the network rule let them in?** `sudo iptables -vL ORISOC -n`. If the DROP lines count up,
   add the sender's network to `orisoc_syslog_networks`.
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
| "There is no credential named ..." | Store it under Integrations, Credentials, in the same tenant. Or use a file: put the password into that file. User 10001 has to be able to read it: `sudo chgrp 10001 FILE && sudo chmod 640 FILE`. |
| "The stored credential cannot be opened" | `CREDENTIALS_KEY` in the settings file is not the one that encrypted it. Bring the old value back, or store the credential again. |
| The connection test runs into a timeout | The service `inputs` does the test. Look at `sudo orisoc ps inputs`, then at the firewall between this server and the other one. |
| Web API: 401 or 403 | The key has expired, or misses a permission. The catalog entry names the ones that are needed. |
| Web API: 429 | Lower "Requests in a minute". The input waits as long as the server asks, and goes on. |
| Web API: works, but events are missing | `items` points to another list, or `time_field` is not the time that the filter uses. Test the connection, and compare. |
| Webhook: 401 | The signature does not match. Check the name of the header and the credential. Some products sign with a prefix such as `sha256=`, which is accepted. |
| SNMP: no answer | Version, community or user. Try `snmpwalk` from the server. Devices often accept only listed addresses. |
| Kafka: no answer | The brokers announce names (`advertised.listeners`) that this server cannot resolve |
| SQL: nothing new arrives | The column that grows has to be larger in every new row, such as an id. A changed row is not read again. |
| Files: nothing is read | The folder is below `import/TENANT/` (`/var/lib/orisoc/import/` with Ansible), and the pattern is `*.log` by default |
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
| A rule never fires | Look at the fields that it needs, on the page of the rule. Search for events where they are filled. |
| No attack chains | They need three tactics from three rules within 48 hours, for the same account, computer or address |
| No alerts at all | Is the detector running? Is the rule on? Use "Test on the last 24 hours". |
| The test finds something, but there is no alert | The events are older than `DETECTION_BACKFILL_HOURS`, or an alert of the same group is closed and nothing new has happened since |
| A rule shows "Problem" | Point at it to read why. Often it takes too long: search for fewer events, or raise `DASHBOARD_MAX_EXECUTION_SECONDS`. |
| Too many alerts | Exclude harmless activity in the rule, for example `-src_ip:10.0.0.7`, or raise its number |
| No notifications | `sudo orisoc logs detector \| grep webhook`. The severity has to be at least `ALERT_WEBHOOK_MIN_SEVERITY`. |

## Threat intelligence and assistant

| Symptom | Cause and fix |
|---|---|
| "OpenCTI refused the token" | Wrong token, or its user has no read access |
| "OpenCTI could not be reached" | Name, port or certificate. For a private CA, set `OPENCTI_CA_FILE`. |
| OpenCTI syncs, but few indicators appear | Only plain STIX patterns with a score of at least `OPENCTI_MIN_SCORE` are used |
| "The limit per minute is reached" | The free VirusTotal key allows 4 a minute |
| "This is an internal value" | Private addresses and internal names are not sent out, on purpose |
| The assistant does not understand a question | Name the account, computer or address and the time. Use the [examples](ASSISTANT_GUIDE.md#what-to-ask), or [connect a model](AI_INTEGRATION_GUIDE.md). |
| The assistant finds nothing, although there are events | Open the evidence: is the period right, is the name spelled as in the logs? "No user or computer named ... was seen" means that it left the word out. |
| Answers are written by fixed rules, although a model is connected | The note below the answer says why: the policy, a limit, or an error. AI settings, Log shows the request. |
| The test of a provider fails | Address without `/chat/completions`, exact model name, a valid key. A server on this computer is `host.docker.internal`, not `localhost`. |
| "Paused" next to a provider | It failed, and is asked again after a minute |
| A local model answers after minutes | It runs on the processor. Use a smaller model or a graphics card, and raise the seconds of the provider. |

## Boards, reports and controls

| Symptom | Cause and fix |
|---|---|
| A widget says "You need the right … to see this" | The board gives no rights. Ask for the right that it names, or take the widget out of your copy. |
| "Not known" instead of a number | There are no data for it, and the line below says which. It is not an error. |
| A report lacks a part | Its maker had no right for it. The report says so at its beginning. |
| "Somebody else reviews and approves it" | Nobody can approve the own report, board, playbook or exception |
| A link to a report does not work any more | Its time or its uses are over, it was taken back, the reader lost a right, or the reader signed in with another account |
| A schedule stopped | Its owner was turned off or lost the right. Open it with an account that has it, and save it. |
| All controls are "Nobody tested it" | **Compliance → Controls → Measure by itself** |
| A control says "The check could not run" | The database was busy or starting. It is tried again after 15 minutes. |
| A playbook cannot be put into use | You wrote it. Another person has to. |
| An MCP server is not asked any more | Its tool or its name changed. Look at it, and approve it again. |
| The console is still dark after the upgrade | Your browser remembers the old choice. **Light theme** at the bottom of the menu. |
| A container is "unhealthy" on a very slow server | Look at `docker logs`. Its sign of life is older than its limit. |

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
| You changed `orisoc_domain`, and the self-signed certificate has the old name | Remove `/etc/orisoc/certs/server.crt` and `server.key`, and run `playbooks/configure.yml` |
| Ansible: a line begins with BLOCK | See the [preflight messages](DEPLOY_UBUNTU_24_04.md#preflight-messages) |
| `orisoc verify` fails right after a reboot | The services are still starting. Wait two minutes. |
| Ansible: "This server is not prepared" | Run `deploy.yml` before `playbooks/release.yml` |
| An upgrade says that the earlier version runs again | The message names the step that failed. Look at `sudo orisoc logs --since 15m`. |
| A tenant stays "pending" | `sudo orisoc run --rm migrate` creates its databases |
| Grafana refuses the password | `GRAFANA_ADMIN_PASSWORD` only works on the first start. Reset it: `sudo orisoc exec grafana grafana cli admin reset-admin-password NEW`. |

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
sudo orisoc verify > report.txt
sudo orisoc ps >> report.txt
sudo orisoc logs --since 1h | grep -E 'ERROR|WARNING' | tail -n 200 >> report.txt
```
