# Log sources

- [What is supported](#what-is-supported)
- [How logs arrive](#how-logs-arrive)
- [Connect a source](#connect-a-source): Linux, Windows, firewalls, cloud, applications
- [Add a format of your own](#add-a-format-of-your-own)
- [Fields](#fields)

## What is supported

**Format** is what the platform understands without further work. **Delivery** is how the logs get to
it. "Forwarder" means that a separate program has to fetch the logs, because the platform does not
connect to that service itself.

| Source | Format | Delivery | Tested with |
|---|---|---|---|
| Linux system and authentication logs | Logons, sudo, su, accounts, groups, UFW and iptables, auditd | rsyslog, Fluent Bit | Real rsyslog on Ubuntu 22.04, real account changes |
| Windows event log and Sysmon (JSON) | Logons, Kerberos, accounts, groups, services, processes, PowerShell, Sysmon 1, 3, 11, 22, Defender Antivirus | Fluent Bit, Winlogbeat or NXLog | Records in their formats; not on Windows |
| Fortinet FortiGate | Traffic, admin and VPN logons, IPS, antivirus, web filter | Syslog | Documented log lines |
| Palo Alto Networks PAN-OS | Traffic, threat, system, config | Syslog | Documented log lines |
| Cisco ASA, Firepower and IOS | Access lists, connections, logons, VPN, configuration | Syslog | Documented log lines |
| Suricata EVE JSON | Alerts, DNS, HTTP, TLS, flows | Fluent Bit, or syslog with JSON | Documented records |
| nginx and Apache access logs, nginx error log | Combined format | Syslog, Fluent Bit | Fluent Bit 5.2.2 |
| PostgreSQL server log | Logons, errors | Syslog, Fluent Bit | Documented log lines |
| MySQL and MariaDB error log | Logon failures, errors | Syslog, Fluent Bit | Documented log lines |
| AWS CloudTrail | All events | **Forwarder** | Documented records; not with AWS |
| Microsoft Entra ID, Azure, Microsoft 365 and Defender XDR | Sign-ins, directory changes, activity log, unified audit log, alerts | **Forwarder** | Documented records; not with Microsoft |
| Google Cloud audit logs | All audit logs | **Forwarder** | Documented records; not with Google |
| Okta System Log | Logons, account changes | **Forwarder** | Documented records; not with Okta |
| Common Event Format (Kaspersky, Trend Micro, Check Point and others) | Standard fields of CEF | Syslog | Lines in this format |
| Log Event Extended Format (IBM QRadar) | Standard fields of LEEF | Syslog | Lines in this format |
| JSON with common field names (ECS, or this platform's own names) | Fields with known names | HTTPS, syslog | Sent by the tests |
| Any other syslog message | Time, host, program and text. No user or address. | Syslog | rsyslog |

No physical device and no cloud account was available for testing. The parsers follow the vendors'
documentation. Firmware versions differ, so check a new source with the search
`source_name:"My source" parse_status:failed,partial`.

### What needs integration work

| Source | What is missing |
|---|---|
| Services with an API only (Microsoft Graph, Okta, GitHub, Google Workspace) | A program that calls the API and posts the records to `/api/v1/logs` |
| Windows Event Forwarding, plain XML events | An agent that sends JSON. XML is not read. |
| NetFlow, sFlow, SNMP traps | A collector that turns them into JSON or syslog, such as Vector or Telegraf |
| Databases with audit tables (Oracle, SQL Server) | A job that exports the audit records, plus a custom format |
| Kubernetes audit log | Arrives as generic JSON. Map its fields with a custom format. |
| Other firewalls, EDR and proxy products | CEF or LEEF if they offer it, otherwise a [custom format](#add-a-format-of-your-own) |

There is no agent of its own, and no response action such as isolating a computer.

## How logs arrive

| Way | Address | Identified by |
|---|---|---|
| Syslog, UDP or TCP | port 514 (5514 in the local demo) | The sender's address |
| Syslog over TLS | port 6514 | The sender's address, optionally a client certificate |
| HTTPS | `POST /api/v1/logs` | A key for each source |

UDP loses messages when the network is busy, and nobody notices. Prefer TLS, then TCP.

Both syslog formats (RFC 3164 and 5424) work, with line breaks or a length in front of each message.
Syslog of unknown senders is stored under the source "Unassigned", and the senders are listed under Log
sources. Set `COLLECTOR_ACCEPT_UNKNOWN=false` to refuse them instead.

**Add the source in the web app** under Log sources, Add log source:

- **Sent from**: addresses or networks. The most exact network wins, so you can add 10.0.0.0/8 as
  "Office" and 10.0.0.1 as "Firewall".
- **Format**: leave "Recognize automatically", unless it picks the wrong one.
- **Time zone**: for devices that send local time without saying so. Cisco IOS and older syslog do.
- **Keep for**: the events are deleted after this many days.
- **Alert when silent**: raises an alert when nothing arrives for that long.

## Connect a source

### Linux

With Ansible, for many servers. The logs are encrypted and wait on disk while the platform is down.

```sh
# The server's certificate, or the CA that signed it
scp siem.company.example:/etc/eventscope/certs/server.crt files/siem-ca.crt

ansible-playbook forward-logs.yml -i inventory.ini \
  -e forwarder_server=siem.company.example -e forwarder_ca_cert=files/siem-ca.crt
```

By hand: copy `agents/rsyslog/60-eventscope.conf` to `/etc/rsyslog.d/`, install `rsyslog-gnutls`, change
the server name and restart rsyslog.

To see commands that people run, install auditd with rules for `execve`, and forward its log.

### Windows

1. Add a log source with the type HTTPS, and copy the key.
2. Install Fluent Bit, and use `agents/fluent-bit/windows.yaml` with the server's name and the key.
3. Turn on auditing. Without it, Windows does not write the events that the rules need:

   ```bat
   auditpol /set /subcategory:"Logon" /success:enable /failure:enable
   auditpol /set /subcategory:"User Account Management" /success:enable
   auditpol /set /subcategory:"Security Group Management" /success:enable
   auditpol /set /subcategory:"Process Creation" /success:enable
   ```

   Also turn on "Include command line in process creation events" and "Turn on PowerShell Script Block
   Logging" by group policy. In a domain, set all of this with group policy.
4. Sysmon adds network connections, DNS queries and file hashes.

Winlogbeat and NXLog work as well, when they post JSON to `/api/v1/logs` with the key.

### Firewalls and network devices

FortiGate, in the CLI:

```
config log syslogd setting
    set status enable
    set server "10.0.0.50"
    set port 514
    set format default
end
```

Cisco ASA, and IOS:

```
logging enable                          service timestamps log datetime msec show-timezone
logging timestamp                       logging host 10.0.0.50
logging trap informational              logging trap informational
logging host inside 10.0.0.50           login on-failure log
```

Palo Alto Networks: create a syslog server profile with the BSD format, and a log forwarding profile
for traffic and threat logs. Leave the custom log format empty.

### Kaspersky Security Center

Security Center exports its events to a SIEM: in the properties of the Administration Server, under
Event export, choose the CEF format and enter the address, port 514 and TCP. Mark the event types for
export in the policies. The menu differs between versions. Add the server as a syslog source with the
format CEF. This setup was not tested with a real Security Center.

### Cloud

[Vector](https://vector.dev) fetches the logs and posts them. The files in `agents/vector` hold the
setup steps for AWS CloudTrail, Azure (Entra ID, activity log) and Google Cloud. Give each its own log
source and key.

### Applications

Send JSON. These names are understood directly, and so are their ECS names, such as `source.ip`:

```sh
curl https://siem.company.example/api/v1/logs \
  -H "Authorization: Bearer esl_..." \
  -d '{"timestamp": "2026-12-25T10:15:00Z", "action": "logon", "outcome": "failure",
       "user": "alice", "src_ip": "203.0.113.45", "host": "crm01", "message": "Wrong password"}'
```

- One object, a list, or one object per line. Plain text lines work too.
- `Content-Encoding: gzip` is accepted. A request can hold 20 MB, also after unpacking.
- Repeat a request with the same `Idempotency-Key` header, and it is stored once.
- The answer tells how many records were parsed. Records that were not understood are stored as text.

## Add a format of your own

Under Log sources, New format. No restart is needed; new logs use it within 15 seconds. For a line like

```
25.12.2026 10:15:00 LOGIN FAIL bob from 203.0.113.9
```

| Setting | Value |
|---|---|
| Kind | Text, with a pattern |
| Use it for lines that match | `LOGIN (OK|FAIL)` |
| Pattern | `^(?P<when>\S+ \S+) LOGIN (?P<result>\w+) (?P<user>\w+) from (?P<addr>\S+)$` |
| Fields | `src_ip = addr` and `outcome = result` |
| Fixed values | `action = logon` and `category = authentication` |
| Replace values | `outcome: OK = success` and `outcome: FAIL = failure` |
| Time field, time format | `when`, `%d.%m.%Y %H:%M:%S` |

Paste example lines, and select Test. A part with the name of a field, here `user`, needs no entry
under Fields. Everything else is kept under "Other fields" and can be searched as `fields.name`.

Patterns use [RE2](https://github.com/google/re2/wiki/Syntax), which has no look-ahead and no
back-references, and in return cannot hang on hostile input.

**In code**: add a class to `backend/app/siem/parsers/` with a `sample`, a `matches` and a `parse`
method, and the decorator `@register`. Nothing else has to change. The tests require an expected result
for its sample.

## Fields

Every event has the same fields, so one search covers all sources. `user` never holds the domain, and
`host` is in small letters, so that the same person and computer match across sources.

| Group | Fields |
|---|---|
| What happened | `category`, `action`, `outcome`, `severity`, `message`, `event_code`, `rule_name` |
| Who | `user`, `user_domain`, `target_user` |
| Where | `host`, `host_ip`, `src_ip`, `src_port`, `src_country`, `dst_ip`, `dst_port`, `dst_country`, `protocol`, `direction`, `bytes_in`, `bytes_out` |
| Process and file | `process`, `process_path`, `command_line`, `parent_process`, `file_path`, `file_hash` |
| Web and DNS | `domain`, `url`, `http_method`, `http_status`, `user_agent` |
| Threat intelligence | `threat_indicator`, `threat_source`, `threat_score` |
| Origin | `source_name`, `source_type`, `collector`, `vendor`, `product`, `parse_status` |

`action` is one of: `logon`, `logoff`, `privilege_use`, `account_created`, `account_changed`,
`account_deleted`, `account_locked`, `password_changed`, `group_member_added`, `group_member_removed`,
`connection_allowed`, `connection_denied`, `connection_closed`, `threat_detected`, `process_start`,
`service_installed`, `task_created`, `log_cleared`, `logging_disabled`, `file_changed`, `web_request`,
`dns_query`, `database_query`, `config_changed`, `api_call`, `other`.

The original record is always kept next to these fields, up to 32 KB.
