# Guide for administrators

## First week

1. Create an account for each person under **Admin**. Shared accounts make the audit log useless.
2. Install [your own certificate](INSTALLATION.md#https).
3. Connect the log sources in this order, because the first ones carry most of the detection: firewall,
   domain controllers, VPN and cloud sign-ins, Linux servers, endpoint protection, web servers.
4. Set **Alert when silent** for every source that normally sends all day.
5. After two days, open **Detections** and look at the number of alerts. Exclude harmless activity in the
   rules that are too loud.
6. Copy the backups to another system, and [restore one](BACKUP.md#try-a-restore) on a test machine.

## Users

Under Admin, New user. Roles are explained in the [guide for analysts](ANALYST_GUIDE.md#what-your-role-allows).
A new password, a new role or a disabled account ends that person's sessions within seconds. Accounts are
disabled, not deleted, so that the audit log keeps its names.

Locked out? Create another administrator on the server:

```sh
sudo eventscope run --rm -it backend python -m app.cli.create_admin you@company.example "Your Name"
```

There is no single sign-on and no second factor. Restrict who can reach the web app with
`eventscope_web_networks`, or put a proxy with single sign-on in front of it.

## Log sources

The page shows the state of each source, the events of the last 24 hours, and how many could not be
parsed. Details are in [Log sources](LOG_SOURCES.md).

- **Unknown senders** are stored, but nobody maintains them. Assign them to a source.
- **Not parsed**: the text is stored and can be searched, but rules cannot use it. Search for
  `source_name:"My source" parse_status:failed`, and add a format.
- **New key** replaces the key of an HTTPS source. The old one stops within 15 seconds.
- **Keep for** applies to new events. "Also change events that are stored already" applies it to old ones;
  a shorter time then deletes events for good.

## Storage

Watch the free space on the disk with Docker's data, `/var/lib/docker`. Eventscope raises no alert when a
disk fills up. At 90% ClickHouse still works; when it is full, new events wait in the collector's spool
(1 GB) and are then lost.

```sh
df -h /var/lib/docker
sudo eventscope exec clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "
  SELECT source_name, formatReadableQuantity(count()) AS events, formatReadableSize(sum(length(raw))) AS text
  FROM analytics.security_events WHERE timestamp > now() - INTERVAL 1 DAY GROUP BY 1 ORDER BY count() DESC FORMAT Pretty"'
```

To save space, stop logging what nobody uses at the source, such as allowed connections between internal
servers. Shorter retention is the second step.

## Services

Under Log sources, Services shows if the collector and the detector are running. On the server:

```sh
sudo eventscope ps
sudo eventscope verify
sudo eventscope logs --since 1h detector | grep ERROR
```

| Service | If it stops |
|---|---|
| `collector` | Syslog is lost, except from senders that wait and retry, such as rsyslog over TCP or TLS |
| `detector` | No new alerts. It catches up to 24 hours after a restart. |
| `backend` | No web app and no HTTPS intake. Agents wait and retry. |
| `clickhouse` | Web app down. Syslog waits in the spool, up to `SPOOL_MAX_BYTES`. |

Nothing outside the server notices when the whole server is down. Monitor it from another system, for
example by requesting `https://siem.company.example/`.

## Audit log

Under Admin: sign-ins, denied access, questions, exports, opened events, look-ups, and every change to
alerts, rules, sources, formats, indicators and users. It is kept for 365 days. The application can add
records but not change them.

## Regular tasks

| Every | Do |
|---|---|
| Day | Look at silent sources and failed rules |
| Week | Check that the backup ran: `systemctl status eventscope-backup` |
| Month | `sudo apt upgrade`, and [upgrade](UPGRADING.md) Eventscope. Review accounts. |
| Three months | Restore a backup on a test machine. Review the rules with the analysts. |
