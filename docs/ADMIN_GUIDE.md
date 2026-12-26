# Guide for administrators

## First week

1. Create an account for each person under **Admin**. Shared accounts make the audit log useless.
2. Install [your own certificate](ANSIBLE_DEPLOYMENT.md#https), and copy the [backup passphrase](BACKUP_RESTORE.md#the-passphrase)
   into your password manager.
3. Connect the log sources in this order, because the first ones carry most of the detection: firewall,
   domain controllers, VPN and cloud sign-ins, Linux servers, endpoint protection, web servers.
4. Set **Alert when silent** for every source that normally sends all day.
5. After two days, open **Detections** and look at the number of alerts. Exclude harmless activity in the
   rules that are too loud.
6. Import your [assets](INCIDENT_RESPONSE_GUIDE.md#assets-and-vulnerabilities), at least the important ones.
7. Copy the backups to another system, and [restore one](BACKUP_RESTORE.md#try-a-restore) on a test machine.

## Users

Under Admin, New user. Roles are explained in the [guide for analysts](ANALYST_GUIDE.md#what-your-role-allows).
A new password, a new role or a disabled account ends that person's sessions within seconds. Accounts are
disabled, not deleted, so that the audit log keeps its names.

Locked out? Create another administrator on the server:

```sh
sudo orisoc run --rm -it backend python -m app.cli.create_admin you@company.example "Your Name"
```

There is no single sign-on and no second factor. Restrict who can reach the web app with
`orisoc_web_networks`, or put a proxy with single sign-on in front of it.

## Roles

Admin, Roles shows the three built-in roles, and roles of your own. Useful examples:

| Role | Permissions |
|---|---|
| Approver | The rights of an analyst and `response:approve` |
| Auditor | `soc:read`, `reports:read`, `audit:read` |
| Rule author | `logs:read`, `alerts:read`, `detections:read`, `detections:write` |
| Script that opens tickets | `alerts:read` |
| Data protection officer | `ai:manage`, `audit:read` |

You cannot create a role with more rights than your own.

## Tenants

Only administrators of the first tenant see Admin, Tenants. Each tenant is a separate world with its own
sources, alerts, users, rules and cases.

1. Register it, with a short name and, if you want, a limit of events per second.
2. Create its databases on the server: `sudo orisoc run --rm migrate`.
3. Switch to it at the top of the page, and create its first administrator under Admin.
4. Add its log sources there. The sender's address or the key decides which tenant a log belongs to, so two
   tenants cannot use the same sender address.

To delete a tenant with everything in it:
`sudo orisoc run --rm migrate python -m app.cli.tenants remove NAME --delete-all-data`.

## Integrations

**Integrations** shows everything that sends or is read, with its health, statistics and problems, and the catalog to
connect more. The [integration guide](INTEGRATION_GUIDE.md) explains it, with [credentials](INTEGRATION_GUIDE.md#credentials)
and [what to do about a problem](INTEGRATION_GUIDE.md#health-and-problems). Inputs, connection tests and forwarding
need an administrator of the platform, because they make the server connect to other addresses.

## Language models

None is needed. **AI settings** holds the providers, the policy for what may leave the platform, and a log of every
request. The [AI integration guide](AI_INTEGRATION_GUIDE.md) shows the steps. Decide the policy together with whoever
answers for data protection, before you add a hosted model.

## Log sources

The page shows the state of each source, the events of the last 24 hours, and how many could not be
parsed. Details are in the [connector catalog](CONNECTOR_CATALOG.md).

- **Unknown senders** are stored, but nobody maintains them. Assign them to a source.
- **Not parsed**: the text is stored and can be searched, but rules cannot use it. Search for
  `source_name:"My source" parse_status:failed`, and add a format.
- **New key** replaces the key of an HTTPS source. The old one stops within 15 seconds.
- **Inputs** reads from Kafka, SQL, files and other places. The page shows when each one ran, what it
  brought, and its last error.
- **Routing** drops, tags, combines or forwards events before they are stored.
- **Keep for** applies to new events. "Also change events that are stored already" applies it to old ones;
  a shorter time then deletes events for good.

## Storage

Watch the free space on the disk with Docker's data, `/var/lib/docker`. The
[monitoring](DEPLOYMENT_GUIDE.md#monitoring) warns at 85%, if you turned it on. When the disk is full, new
events wait in the collector's spool (1 GB) and are then lost.

```sh
df -h /var/lib/docker
sudo orisoc exec clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "
  SELECT source_name, formatReadableQuantity(count()) AS events, formatReadableSize(sum(length(raw))) AS text
  FROM analytics.security_events WHERE timestamp > now() - INTERVAL 1 DAY GROUP BY 1 ORDER BY count() DESC FORMAT Pretty"'
```

To save space, stop logging what nobody uses at the source, such as allowed connections between internal
servers. [Routing](CONNECTOR_CATALOG.md#routing) can drop it here instead. Shorter retention is the next step,
and then [cold storage](DEPLOYMENT_GUIDE.md#cold-storage).

## Services

Under Log sources, Services shows if the collector and the detector are running. On the server:

```sh
sudo orisoc ps
sudo orisoc verify
sudo orisoc logs --since 1h detector | grep ERROR
```

| Service | If it stops |
|---|---|
| `collector` | Syslog is lost, except from senders that wait and retry, such as rsyslog over TCP or TLS |
| `detector` | No new alerts. It catches up to 24 hours after a restart. |
| `backend` | No web app and no HTTPS intake. Agents wait and retry. |
| `inputs` | Kafka, SQL and the others are not read, and connections cannot be tested. They go on where they stopped. |
| `postgres` | No cases, assets or response. Logs are still stored. |
| `clickhouse` | Web app down. Syslog waits in the spool, up to `SPOOL_MAX_BYTES`. |

Nothing outside the server notices when the whole server is down. Monitor it from another system, for
example by requesting `https://siem.company.example/`.

## Audit log

Under Admin: sign-ins, denied access, questions, exports, opened events, look-ups, response actions, and
every change to alerts, cases, assets, rules, sources, inputs, users, roles and tenants. It is kept for 365 days. The application can add
records but not change them.

## Regular tasks

| Every | Do |
|---|---|
| Day | Look at silent sources, failing inputs and rules, and actions that wait for approval |
| Week | Check that the backup ran: `systemctl status orisoc-backup` |
| Month | `sudo apt upgrade`, and [upgrade](UPGRADING.md) OriSOC. Review accounts. |
| Three months | Look at the log of AI requests, if a hosted model is used. Restore a backup on a test machine. Review the rules with the analysts. |
